#!/usr/bin/env python3
"""Synthetic K24-R16 batch benchmark; no production data or policy authority."""
import argparse
import json
import platform
import time

import numpy as np

SOURCE = r"""
__kernel void k24(__global const uchar *x, __global const uchar *h,
                  __global const char *w, __global const int *b,
                  __global const uchar *alpha, __global const char *v,
                  __global const int *c, __global uchar *hout,
                  __global char *yout) {
    const uint row = get_group_id(0);
    const uint j = get_local_id(0);
    __local int next[16];
    int a = b[j];
    for (uint i = 0; i < 24; ++i)
        a += (int)x[row*24+i] * (int)w[j*40+i];
    for (uint i = 0; i < 16; ++i)
        a += (int)h[row*16+i] * (int)w[j*40+24+i];
    int candidate = clamp(a >> 7, 0, 127);
    int gate = alpha[j];
    int z = ((128-gate)*(int)h[row*16+j]+gate*candidate+64) >> 7;
    next[j] = z;
    hout[row*16+j] = (uchar)z;
    barrier(CLK_LOCAL_MEM_FENCE);
    if (j < 4) {
        int q = c[j];
        for (uint i = 0; i < 16; ++i)
            q += next[i]*(int)v[j*16+i];
        yout[row*4+j] = (char)clamp(q >> 7, -128, 127);
    }
}
"""


def model(rng):
    return (rng.integers(-128, 128, (16, 40), dtype=np.int8),
            rng.integers(-4096, 4096, 16, dtype=np.int32),
            rng.integers(0, 129, 16, dtype=np.uint8),
            rng.integers(-128, 128, (4, 16), dtype=np.int8),
            rng.integers(-4096, 4096, 4, dtype=np.int32))


def cpu(x, h, m):
    w, b, alpha, v, c = m
    inp = np.concatenate((x, h), axis=1).astype(np.int32)
    cand = np.clip((inp @ w.astype(np.int32).T + b) >> 7, 0, 127)
    gate = alpha.astype(np.int32)
    next_h = ((128-gate)*h.astype(np.int32)+gate*cand+64) >> 7
    y = np.clip((next_h @ v.astype(np.int32).T + c) >> 7, -128, 127)
    return next_h.astype(np.uint8), y.astype(np.int8)


def measure(run, batch, runs):
    for _ in range(5):
        run()
    samples = []
    for _ in range(runs):
        start = time.perf_counter_ns()
        run()
        samples.append((time.perf_counter_ns()-start)/1000)
    return {"p50_us": float(np.percentile(samples, 50)),
            "p95_us": float(np.percentile(samples, 95)),
            "p99_us": float(np.percentile(samples, 99)),
            "events_per_sec": float(batch*1e6/np.mean(samples))}


def devices(cl):
    return [d for p in cl.get_platforms() for d in p.get_devices(device_type=cl.device_type.GPU)]


def gpu_runner(cl, ctx, queue, kernel, m, x, h):
    mf = cl.mem_flags
    constants = [cl.Buffer(ctx, mf.READ_ONLY | mf.COPY_HOST_PTR, hostbuf=a) for a in m]
    xb = cl.Buffer(ctx, mf.READ_ONLY, x.nbytes)
    hb = cl.Buffer(ctx, mf.READ_ONLY, h.nbytes)
    hn = np.empty_like(h)
    yn = np.empty((len(x), 4), dtype=np.int8)
    ho = cl.Buffer(ctx, mf.WRITE_ONLY, hn.nbytes)
    yo = cl.Buffer(ctx, mf.WRITE_ONLY, yn.nbytes)

    def run():
        cl.enqueue_copy(queue, xb, x, is_blocking=False)
        cl.enqueue_copy(queue, hb, h, is_blocking=False)
        kernel(queue, (len(x)*16,), (16,), xb, hb, *constants, ho, yo)
        cl.enqueue_copy(queue, hn, ho, is_blocking=False)
        cl.enqueue_copy(queue, yn, yo, is_blocking=False)
        queue.finish()
        return hn, yn
    return run


def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--cpu-only', action='store_true')
    mode.add_argument('--list-devices', action='store_true')
    mode.add_argument('--gpu', type=int, help='Explicit OpenCL GPU index; no CPU fallback')
    p.add_argument('--batches', default='1,8,32,128,512,1024')
    p.add_argument('--runs', type=int, default=50)
    args = p.parse_args()
    try:
        batches = [int(x) for x in args.batches.split(',')]
    except ValueError:
        p.error('invalid batch list')
    if not 5 <= args.runs <= 10000 or any(not 1 <= b <= 65536 for b in batches):
        p.error('runs must be 5..10000; batch sizes must be 1..65536')
    device_info = None
    if not args.cpu_only:
        try:
            import pyopencl as cl
            gpu_devices = devices(cl)
        except Exception as exc:
            raise SystemExit(f'OpenCL GPU discovery failed: {exc}') from exc
        if args.list_devices:
            for i, d in enumerate(gpu_devices):
                print(f'{i}: {d.vendor} {d.name}; unified_memory={bool(d.host_unified_memory)}')
            if not gpu_devices:
                raise SystemExit('No OpenCL GPU found')
            return
        if not 0 <= args.gpu < len(gpu_devices):
            p.error('requested GPU index unavailable; no fallback')
        device = gpu_devices[args.gpu]
        device_info = {'vendor': device.vendor, 'name': device.name,
                       'driver': device.driver_version,
                       'host_unified_memory': bool(device.host_unified_memory)}
        ctx = cl.Context([device])
        queue = cl.CommandQueue(ctx)
        start = time.perf_counter_ns()
        kernel = cl.Program(ctx, SOURCE).build().k24
        device_info['compile_ms'] = (time.perf_counter_ns()-start)/1e6
    rng = np.random.default_rng(42)
    m = model(rng)
    results = []
    for batch in batches:
        x = rng.integers(0, 128, (batch, 24), dtype=np.uint8)
        h = rng.integers(0, 128, (batch, 16), dtype=np.uint8)
        want = cpu(x, h, m)
        row = {'batch': batch, 'numpy_cpu': measure(lambda: cpu(x, h, m), batch, args.runs)}
        if device_info is not None:
            run = gpu_runner(cl, ctx, queue, kernel, m, x, h)
            for a, b in zip(run(), want):
                np.testing.assert_array_equal(a, b)
            row['opencl_gpu'] = measure(run, batch, args.runs)
            for a, b in zip(run(), want):
                np.testing.assert_array_equal(a, b)
            row['exact_parity'] = True
        results.append(row)
    print(json.dumps({'host': platform.platform(), 'numpy': np.__version__,
                      'device': device_info, 'runs': args.runs,
                      'model': 'synthetic K24-R16, shifts=7',
                      'scope': 'warm batch, GPU transfers + dispatch + readback; weights resident; no queue delay',
                      'results': results}, indent=2))


if __name__ == '__main__':
    main()
