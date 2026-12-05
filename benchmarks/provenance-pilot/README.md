# Cross-agent file attribution pilot

Run at the repository root (Python 3.10+ on Linux):

```sh
python3 benchmarks/provenance-pilot/run.py --repeats 24 --json /tmp/provenance-pilot.json
```

Two independent Python workers stand in for labeled Agent runs. They perform
real benign file I/O in a private temporary directory; the workload shim calls
`fstat` on its actual descriptors. An offline scorer consumes only the paired
observation metadata. Fixture workers verify one-byte I/O and distinct benign
markers to establish which version was read; no bytes or markers are passed to
the scorer or exported. The suite does **not** use the project's collector,
measure overhead, or test a deployed agent. Suite labels are by
construction. Repeated executions of a fixture are not independent workloads.

| Case | Pair ground truth |
| --- | --- |
| Same path | Reader observes first writer's version |
| Rename | Reader observes writer's version at the new name |
| Hard link | Reader observes writer's version through an alias |
| Replaced object | Independent setup replaces the path with a different inode |
| Failed write | No file was written by the first worker |
| Delayed read | Positive; replay advances the read timestamp by 30 s |
| Identity unavailable | Positive; replay removes the reader's object key |
| Event gap | Positive; replay injects a gap-indicator bit |
| In-place overwrite | Third independent worker rewrites the same inode before read |

The expected relationship is the origin of the last controlled file version,
not proof that bytes were consumed, a high-level intent was followed, or an
action was malicious. In the overwrite case the intermediate operation is part
of the ground-truth workload, not one of the two observations passed to the
scorer. This intentionally exposes why selecting a writer requires version
or intervening-operation evidence, beyond equal device/inode identifiers.

The generic successful-operation path/15-s comparator is **not** the project's
file-contention alert implementation. PID equality is a deliberately weak
sanity control in a workload constructed with independent processes. The
object-selective comparator abstains on unavailable identity and the simulated
gap. The report also compares all methods on the same evidence-available
subset (selected by those two strata, not a coverage curve). Neither raw
device/inode equality nor the current candidate solves versioning, reuse,
namespace boundaries, or an unobserved intervening writer.

The checked-in example JSON is one local run at base
`373b40bc875900eb33574c8035d9b72eeb95c7c9`: Linux 6.18.64, x86-64,
Python 3.12.16; 24 repetitions of nine scenarios. The restricted local
environment provided neither usable BPF capabilities nor readable kernel BTF.
The separate CI Linux capture canary validates live probe output on an
ephemeral hosted runner, not the pilot comparator's attribution accuracy.
