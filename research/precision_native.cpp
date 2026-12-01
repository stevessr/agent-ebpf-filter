// Native scalar research benchmark for weight-only precision. No FP8
// arithmetic claim: packed formats decode into FP32 before each multiply.
#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <vector>

using U=std::uint32_t;
struct Layer {
    U rows,cols,stride;
    std::vector<std::uint8_t> raw;
    std::vector<float> scale,bias,decoded;
};
struct Fixture {
    U fmt,dim,width,n;
    std::array<float,256> lut;
    std::vector<Layer> layers;
    std::vector<float> x,y;
};
template<class T> void read(std::ifstream& f,T* p,size_t n) {
    if(!f.read(reinterpret_cast<char*>(p),n*sizeof(T)))throw std::runtime_error("truncated fixture");
}
float bits(U u){float x;std::memcpy(&x,&u,4);return x;}
float half(U u){
    U sign=(u&0x8000)<<16,e=(u>>10)&31,m=u&1023;
    if(e==0){
        if(!m)return bits(sign);
        int exp=-14;while(!(m&1024)){m<<=1;--exp;}
        return bits(sign|(U(exp+127)<<23)|((m&1023)<<13));
    }
    if(e==31)throw std::runtime_error("nonfinite fp16");
    return bits(sign|((e+112)<<23)|(m<<13));
}
template<unsigned F> float decode(const Layer& l,U r,U c,const Fixture& f){
    auto p=l.raw.data()+r*l.stride;
    if constexpr(F==0){float v;std::memcpy(&v,p+4*c,4);return v;}
    else if constexpr(F==1||F==2){
        U u=U(p[2*c])|(U(p[2*c+1])<<8);
        if constexpr(F==1)return half(u);
        else return bits(u<<16);
    }else if constexpr(F==3){
        int v=p[c];return float(v>=128?v-256:v)*l.scale[r];
    }else if constexpr(F==4){
        int v=(p[c/2]>>(4*(c%2)))&15;return float(v>=8?v-16:v)*l.scale[r];
    }else return f.lut[p[c]]*l.scale[r];
}
Fixture load(const char* path){
    std::ifstream f(path,std::ios::binary);if(!f)throw std::runtime_error("open fixture");
    U h[5];read(f,h,5);
    if(h[0]!=0x4b323650||h[1]>8||(h[2]!=24&&h[2]!=26&&h[2]!=32&&h[2]!=40)||
       (h[3]!=0&&h[3]!=8&&h[3]!=16&&h[3]!=20)||h[4]==0||h[4]>100000)throw std::runtime_error("bad header");
    Fixture a{};a.fmt=h[1];a.dim=h[2];a.width=h[3];a.n=h[4];read(f,a.lut.data(),256);
    const U bits_per[]={32,16,16,8,4,8,8,8,8};
    auto layer=[&](U rows,U cols){
        Layer l{};l.rows=rows;l.cols=cols;l.stride=(cols*bits_per[a.fmt]+7)/8;
        l.raw.resize(rows*l.stride);l.scale.resize(rows);l.bias.resize(rows);
        read(f,l.raw.data(),l.raw.size());read(f,l.scale.data(),rows);read(f,l.bias.data(),rows);
        a.layers.push_back(std::move(l));
    };
    if(a.width){layer(a.width,a.dim);layer(4,a.width);}else layer(4,a.dim);
    a.x.resize(a.n*a.dim);a.y.resize(a.n*4);read(f,a.x.data(),a.x.size());read(f,a.y.data(),a.y.size());
    if(f.peek()!=EOF)throw std::runtime_error("trailing bytes");
    return a;
}
template<unsigned F> void expand(Fixture& f){
    for(auto& l:f.layers){
        l.decoded.resize(l.rows*l.cols);
        for(U r=0;r<l.rows;++r)for(U c=0;c<l.cols;++c){
            float v=decode<F>(l,r,c,f);if(!std::isfinite(v))throw std::runtime_error("nonfinite weight");
            l.decoded[r*l.cols+c]=v;
        }
    }
}
template<unsigned F,bool Packed> void step(const Fixture& f,const float* x,float* out){
    float hidden[20];
    for(size_t j=0;j<f.layers.size();++j){
        const auto& l=f.layers[j];bool last=j+1==f.layers.size();
        float* dest=last?out:hidden;
        for(U r=0;r<l.rows;++r){
            float a=l.bias[r];
            for(U c=0;c<l.cols;++c){
                float w;
                if constexpr(Packed)w=decode<F>(l,r,c,f);
                else w=l.decoded[r*l.cols+c];
                a+=x[c]*w;
            }
            dest[r]=last?a:std::clamp(a,0.f,1.f);
        }
        x=hidden;
    }
}
volatile float sink=0;
template<unsigned F,bool Packed> double bench(const Fixture& f){
    using Clock=std::chrono::steady_clock;
    auto start=Clock::now();size_t n=0;U i=0;float z[4];
    do{
        for(int j=0;j<256;++j){
            step<F,Packed>(f,f.x.data()+i*f.dim,z);
            sink=z[0]+z[1]+z[2]+z[3];
            if(++i==f.n)i=0;
        }
        n+=256;
    }while(Clock::now()-start<std::chrono::milliseconds(30));
    return std::chrono::duration<double,std::nano>(Clock::now()-start).count()/double(n);
}
template<unsigned F> void run(Fixture& f){
    expand<F>(f);float maxerr=0;
    for(U i=0;i<f.n;++i){
        float a[4],b[4];step<F,true>(f,f.x.data()+i*f.dim,a);step<F,false>(f,f.x.data()+i*f.dim,b);
        for(U j=0;j<4;++j){
            float expected=f.y[i*4+j],err=std::abs(a[j]-expected);
            if(!std::isfinite(expected)||!std::isfinite(a[j])||a[j]!=b[j]||err>1e-4f+1e-5f*std::abs(expected))
                throw std::runtime_error("decoded native vs Python parity");
            maxerr=std::max(maxerr,err);
        }
    }
    bench<F,true>(f);bench<F,false>(f);
    double p[3],d[3];
    for(int i=0;i<3;++i){if(i%2){d[i]=bench<F,false>(f);p[i]=bench<F,true>(f);}else{p[i]=bench<F,true>(f);d[i]=bench<F,false>(f);}}
    std::cout<<std::setprecision(10)<<"{\"events\":"<<f.n<<",\"max_logit_error\":"<<maxerr
             <<",\"packed_ns\":["<<p[0]<<","<<p[1]<<","<<p[2]<<"],\"resident_fp32_ns\":["<<d[0]<<","<<d[1]<<","<<d[2]<<"]}\n";
}
int main(int argc,char**argv){
    try{
        if(argc!=2)throw std::runtime_error("fixture path required");
        const U one=1;if(*reinterpret_cast<const unsigned char*>(&one)!=1)throw std::runtime_error("little-endian host required");
        Fixture f=load(argv[1]);
        switch(f.fmt){
            case 0:run<0>(f);break;case 1:run<1>(f);break;case 2:run<2>(f);break;
            case 3:run<3>(f);break;case 4:run<4>(f);break;case 5:run<5>(f);break;
            case 6:run<6>(f);break;case 7:run<7>(f);break;case 8:run<8>(f);break;
        }
    }catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}
}
