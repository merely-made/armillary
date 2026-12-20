use std::marker::PhantomData;
use std::rc::Rc;

#[derive(Default)]
pub struct KernelThread {
    _pin: PhantomData<Rc<()>>,
}

impl KernelThread {
    pub fn new() -> Self {
        Self { _pin: PhantomData }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_thread_is_zero_sized() {
        assert_eq!(std::mem::size_of::<KernelThread>(), 0, "the marker is free");
    }

}
