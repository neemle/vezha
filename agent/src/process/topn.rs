use crate::grpc::proto::ProcessGroupSample;

pub struct TopNTracker {
    size: usize,
}

impl TopNTracker {
    pub fn new(size: usize) -> Self {
        Self { size }
    }

    pub fn apply(&self, groups: &mut Vec<ProcessGroupSample>) {
        groups.truncate(self.size);
    }
}
