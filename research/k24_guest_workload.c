/* Single-threaded, synthetic workload for an isolated QEMU guest. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static void die(const char *s) { perror(s); _exit(1); }
static void network(const char *ip, int deny) {
    struct sockaddr_in a = {.sin_family=AF_INET,.sin_port=htons(12345)};
    if (inet_pton(AF_INET,ip,&a.sin_addr)!=1) die("inet_pton");
    int fd=socket(AF_INET,SOCK_DGRAM,0);
    if(fd<0) die("socket");
    int rc=connect(fd,(struct sockaddr*)&a,sizeof(a));
    if (deny ? !(rc<0 && errno==EACCES) : rc<0) die("unexpected connect result");
    /* Explicit destination is available even if connect was denied. */
    ssize_t n=sendto(fd,"x",1,0,(struct sockaddr*)&a,sizeof(a));
    if (deny ? !(n<0 && errno==EACCES) : n!=1) die("unexpected sendto result");
    close(fd);
}
int main(int argc,char **argv) {
    if(argc==2 && !strcmp(argv[1],"--finish")) return 0;
    if(argc!=4) return 2;
    char input[256],out[256],renamed[256],buf[64];
    if (snprintf(input,sizeof(input),"%s/input",argv[1]) >= (int)sizeof(input) ||
        snprintf(out,sizeof(out),"%s/out",argv[1]) >= (int)sizeof(out) ||
        snprintf(renamed,sizeof(renamed),"%s/renamed",argv[1]) >= (int)sizeof(renamed)) return 2;
    int reps=atoi(argv[3]),deny=!strcmp(argv[2],"mixed");
    if(reps<1 || reps>16) return 2;
    /* Collector selects this stopped task, installs its initial lease, then
       resumes. No selected observation can precede this explicit boundary. */
    if(raise(SIGSTOP)) die("stop");
    for(int i=0;i<reps;i++){
        int fd=open(input,O_RDONLY);
        if(fd<0 || read(fd,buf,sizeof(buf))<=0) die("read fixture");
        close(fd);
        fd=open(out,O_CREAT|O_WRONLY|O_TRUNC,0600);
        if(fd<0 || write(fd,"x",1)!=1) die("write fixture");
        close(fd);
        if(rename(out,renamed) || unlink(renamed)) die("rename/unlink");
        network("127.0.0.1",0);
        network("192.0.2.1",deny);
    }
    pid_t p=fork();
    if(p<0)die("fork");
    if(p==0)_exit(0);
    int status;
    if(waitpid(p,&status,0)!=p || !WIFEXITED(status) || WEXITSTATUS(status)) die("wait");
    execl("/workload","workload","--finish",(char*)0);
    die("exec");
}
