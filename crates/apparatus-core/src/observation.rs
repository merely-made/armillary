use std::{collections::VecDeque, fmt, time::Duration};

macro_rules! identity {
    ($name:ident) => {
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        #[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
        pub struct $name(pub String);
        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self(value.to_owned())
            }
        }
        impl From<String> for $name {
            fn from(value: String) -> Self {
                Self(value)
            }
        }
    };
}

identity!(RunId);
identity!(SourceId);
identity!(SourceBootId);
identity!(OperationId);

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RecordRef {
    pub run: RunId,
    pub source: SourceId,
    pub sequence: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SubjectRef {
    pub namespace: String,
    pub id: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ObservationMetadata {
    pub source_boot: Option<SourceBootId>,
    pub source_time: Option<Duration>,
    pub operation: Option<OperationId>,
    pub cause: Option<RecordRef>,
    pub subject: Option<SubjectRef>,
    pub semantic_revision: Option<u64>,
    pub presented_frame: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Envelope {
    pub schema_version: u16,
    pub reference: RecordRef,
    pub receipt_time: Duration,
    pub metadata: ObservationMetadata,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Observation<P> {
    pub envelope: Envelope,
    pub payload: P,
    pub accounted_bytes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RetentionLimits {
    pub max_records: usize,
    pub max_bytes: usize,
    pub max_age: Duration,
}

impl RetentionLimits {
    pub fn enabled(self) -> bool {
        self.max_records > 0 && self.max_bytes > 0 && !self.max_age.is_zero()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct LossSummary {
    pub rejected_disabled: u64,
    pub rejected_oversized: u64,
    pub rejected_accounting: u64,
    pub evicted: u64,
    pub expired: u64,
    pub dropped: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct StoreStats {
    pub run: RunId,
    pub source: SourceId,
    pub generation: u64,
    pub retained_records: usize,
    pub retained_bytes: usize,
    pub first_retained_sequence: Option<u64>,
    pub last_retained_sequence: Option<u64>,
    pub next_sequence: u64,
    pub loss: LossSummary,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Cursor {
    run: RunId,
    source: SourceId,
    generation: u64,
    next_sequence: u64,
}

impl Cursor {
    pub fn next_sequence(&self) -> u64 {
        self.next_sequence
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Gap {
    pub run: RunId,
    pub source: SourceId,
    pub first_sequence: u64,
    pub next_sequence: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RunBoundary {
    pub previous_run: RunId,
    pub previous_source: SourceId,
    pub previous_generation: u64,
    pub previous_next_sequence: u64,
    pub current_run: RunId,
    pub current_source: SourceId,
    pub current_generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Batch<P> {
    pub records: Vec<Observation<P>>,
    pub gaps: Vec<Gap>,
    pub boundary: Option<RunBoundary>,
    pub stats: StoreStats,
    pub next_sequence: u64,
}

impl<P> Batch<P> {
    pub fn map_payload<Q>(self, mut map: impl FnMut(P) -> Q) -> Batch<Q> {
        Batch {
            records: self
                .records
                .into_iter()
                .map(|record| Observation {
                    envelope: record.envelope,
                    accounted_bytes: record.accounted_bytes,
                    payload: map(record.payload),
                })
                .collect(),
            gaps: self.gaps,
            boundary: self.boundary,
            stats: self.stats,
            next_sequence: self.next_sequence,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectionReason {
    Disabled,
    Oversized,
    AccountingOverflow,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admission {
    Retained(RecordRef),
    Rejected {
        reference: RecordRef,
        reason: RejectionReason,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    TimeWentBackwards,
    SequenceExhausted,
    GenerationExhausted,
    RunNotChanged,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TimeWentBackwards => "host monotonic time went backwards",
            Self::SequenceExhausted => "observation sequence exhausted",
            Self::GenerationExhausted => "observation store generation exhausted",
            Self::RunNotChanged => "a reset requires a new unique run identity",
        })
    }
}
impl std::error::Error for StoreError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResetReport {
    pub previous: StoreStats,
    pub discarded_records: usize,
}

pub struct ObservationStore<P> {
    run: RunId,
    source: SourceId,
    generation: u64,
    limits: RetentionLimits,
    records: VecDeque<Observation<P>>,
    bytes: usize,
    next_sequence: u64,
    last_time: Option<Duration>,
    loss: LossSummary,
}

impl<P> ObservationStore<P> {
    pub fn new(run: RunId, source: SourceId, limits: RetentionLimits) -> Self {
        Self {
            run,
            source,
            generation: 0,
            limits,
            records: VecDeque::new(),
            bytes: 0,
            next_sequence: 1,
            last_time: None,
            loss: LossSummary::default(),
        }
    }

    pub fn limits(&self) -> RetentionLimits {
        self.limits
    }

    pub fn stats(&self) -> StoreStats {
        StoreStats {
            run: self.run.clone(),
            source: self.source.clone(),
            generation: self.generation,
            retained_records: self.records.len(),
            retained_bytes: self.bytes,
            first_retained_sequence: self.records.front().map(|r| r.envelope.reference.sequence),
            last_retained_sequence: self.records.back().map(|r| r.envelope.reference.sequence),
            next_sequence: self.next_sequence,
            loss: self.loss,
        }
    }

    pub fn cursor(&self) -> Cursor {
        self.cursor_at(1)
    }
    pub fn tail_cursor(&self) -> Cursor {
        self.cursor_at(self.next_sequence)
    }

    fn cursor_at(&self, next_sequence: u64) -> Cursor {
        Cursor {
            run: self.run.clone(),
            source: self.source.clone(),
            generation: self.generation,
            next_sequence,
        }
    }

    fn validate_time(&self, now: Duration) -> Result<(), StoreError> {
        if self.last_time.is_some_and(|previous| now < previous) {
            Err(StoreError::TimeWentBackwards)
        } else {
            Ok(())
        }
    }

    fn pop(&mut self) {
        if let Some(record) = self.records.pop_front() {
            self.bytes -= record.accounted_bytes;
        }
    }

    fn prune(&mut self, now: Duration) {
        while self
            .records
            .front()
            .is_some_and(|record| now - record.envelope.receipt_time >= self.limits.max_age)
        {
            self.pop();
            self.loss.expired = self.loss.expired.saturating_add(1);
        }
        while !self.records.is_empty()
            && (!self.limits.enabled()
                || self.records.len() > self.limits.max_records
                || self.bytes > self.limits.max_bytes)
        {
            self.pop();
            self.loss.evicted = self.loss.evicted.saturating_add(1);
        }
    }

    pub fn expire(&mut self, now: Duration) -> Result<StoreStats, StoreError> {
        self.validate_time(now)?;
        self.last_time = Some(now);
        self.prune(now);
        Ok(self.stats())
    }

    pub fn set_limits(&mut self, limits: RetentionLimits, now: Duration) -> Result<(), StoreError> {
        self.validate_time(now)?;
        self.limits = limits;
        self.last_time = Some(now);
        self.prune(now);
        Ok(())
    }

    pub fn record(
        &mut self,
        payload: P,
        payload_encoded_bytes: usize,
        metadata: ObservationMetadata,
        now: Duration,
    ) -> Result<Admission, StoreError> {
        self.validate_time(now)?;
        let following = self
            .next_sequence
            .checked_add(1)
            .ok_or(StoreError::SequenceExhausted)?;
        let reference = RecordRef {
            run: self.run.clone(),
            source: self.source.clone(),
            sequence: self.next_sequence,
        };
        let envelope = Envelope {
            schema_version: 1,
            reference: reference.clone(),
            receipt_time: now,
            metadata,
        };
        let accounted =
            envelope_bytes(&envelope).and_then(|n| n.checked_add(payload_encoded_bytes));
        self.last_time = Some(now);
        self.next_sequence = following;
        self.prune(now);
        let reason = if !self.limits.enabled() {
            self.loss.rejected_disabled = self.loss.rejected_disabled.saturating_add(1);
            Some(RejectionReason::Disabled)
        } else if accounted.is_none() {
            self.loss.rejected_accounting = self.loss.rejected_accounting.saturating_add(1);
            Some(RejectionReason::AccountingOverflow)
        } else if accounted.unwrap() > self.limits.max_bytes {
            self.loss.rejected_oversized = self.loss.rejected_oversized.saturating_add(1);
            Some(RejectionReason::Oversized)
        } else {
            None
        };
        if let Some(reason) = reason {
            return Ok(Admission::Rejected { reference, reason });
        }
        let accounted_bytes = accounted.unwrap();
        while self.records.len() >= self.limits.max_records
            || self.bytes > self.limits.max_bytes - accounted_bytes
        {
            self.pop();
            self.loss.evicted = self.loss.evicted.saturating_add(1);
        }
        self.bytes += accounted_bytes;
        self.records.push_back(Observation {
            envelope,
            payload,
            accounted_bytes,
        });
        Ok(Admission::Retained(reference))
    }

    pub fn note_dropped(&mut self, count: u64, now: Duration) -> Result<(), StoreError> {
        self.validate_time(now)?;
        let following = self
            .next_sequence
            .checked_add(count)
            .ok_or(StoreError::SequenceExhausted)?;
        self.last_time = Some(now);
        self.prune(now);
        self.next_sequence = following;
        self.loss.dropped = self.loss.dropped.saturating_add(count);
        Ok(())
    }

    pub fn reset(&mut self, run: RunId, now: Duration) -> Result<ResetReport, StoreError> {
        if run == self.run {
            return Err(StoreError::RunNotChanged);
        }
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(StoreError::GenerationExhausted)?;
        let previous = self.stats();
        let discarded_records = self.records.len();
        self.records.clear();
        self.bytes = 0;
        self.run = run;
        self.generation = generation;
        self.next_sequence = 1;
        self.last_time = Some(now);
        self.loss = LossSummary::default();
        Ok(ResetReport {
            previous,
            discarded_records,
        })
    }

    pub fn read(
        &mut self,
        cursor: &mut Cursor,
        now: Duration,
        max_records: usize,
    ) -> Result<Batch<P>, StoreError>
    where
        P: Clone,
    {
        self.expire(now)?;
        let boundary = (cursor.run != self.run
            || cursor.source != self.source
            || cursor.generation != self.generation)
            .then(|| RunBoundary {
                previous_run: cursor.run.clone(),
                previous_source: cursor.source.clone(),
                previous_generation: cursor.generation,
                previous_next_sequence: cursor.next_sequence,
                current_run: self.run.clone(),
                current_source: self.source.clone(),
                current_generation: self.generation,
            });
        let mut next = if boundary.is_some() {
            1
        } else {
            cursor.next_sequence
        };
        let mut records = Vec::new();
        let mut gaps = Vec::new();
        if max_records > 0 {
            let starting_sequence = next;
            for record in self
                .records
                .iter()
                .filter(|record| record.envelope.reference.sequence >= starting_sequence)
            {
                if records.len() == max_records {
                    break;
                }
                let sequence = record.envelope.reference.sequence;
                if sequence > next {
                    gaps.push(self.gap(next, sequence));
                }
                next = sequence + 1;
                records.push(record.clone());
            }
            let unread_retained = self
                .records
                .back()
                .is_some_and(|record| record.envelope.reference.sequence >= next);
            if !unread_retained && next < self.next_sequence {
                gaps.push(self.gap(next, self.next_sequence));
                next = self.next_sequence;
            }
            *cursor = self.cursor_at(next);
        }
        Ok(Batch {
            records,
            gaps,
            boundary,
            stats: self.stats(),
            next_sequence: next,
        })
    }

    fn gap(&self, first_sequence: u64, next_sequence: u64) -> Gap {
        Gap {
            run: self.run.clone(),
            source: self.source.clone(),
            first_sequence,
            next_sequence,
        }
    }
}

fn envelope_bytes(envelope: &Envelope) -> Option<usize> {
    fn text(value: &str) -> Option<usize> {
        8usize.checked_add(value.len())
    }
    fn reference(value: &RecordRef) -> Option<usize> {
        text(&value.run.0)?
            .checked_add(text(&value.source.0)?)?
            .checked_add(8)
    }
    let metadata = &envelope.metadata;
    let mut bytes = 2usize
        .checked_add(reference(&envelope.reference)?)?
        .checked_add(12 + 7)?;
    if let Some(value) = &metadata.source_boot {
        bytes = bytes.checked_add(text(&value.0)?)?;
    }
    if metadata.source_time.is_some() {
        bytes = bytes.checked_add(12)?;
    }
    if let Some(value) = &metadata.operation {
        bytes = bytes.checked_add(text(&value.0)?)?;
    }
    if let Some(value) = &metadata.cause {
        bytes = bytes.checked_add(reference(value)?)?;
    }
    if let Some(value) = &metadata.subject {
        bytes = bytes
            .checked_add(text(&value.namespace)?)?
            .checked_add(text(&value.id)?)?;
    }
    if metadata.semantic_revision.is_some() {
        bytes = bytes.checked_add(8)?;
    }
    if metadata.presented_frame.is_some() {
        bytes = bytes.checked_add(8)?;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests;
