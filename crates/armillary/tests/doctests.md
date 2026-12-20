```compile_fail
use armillary::KernelThread;
fn requires_send<T: Send>(_: T) {}
requires_send(KernelThread::new());
```
