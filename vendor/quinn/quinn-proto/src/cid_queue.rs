use std::ops::RangeInclusive;

use crate::{ConnectionId, ResetToken, frame::NewConnectionId};

#[derive(Copy, Clone, Debug)]
struct CidEntry {
    sequence: u64,
    id: ConnectionId,
    reset_token: Option<ResetToken>,
}

/// Sliding window of active Connection IDs
///
/// May contain gaps due to packet loss, reordering, or burned candidate-path CIDs that were
/// retired individually while an earlier active CID remained in service.
#[derive(Debug)]
pub(crate) struct CidQueue {
    /// Active and spare unretired CIDs sorted by ascending `sequence`.
    ///
    /// Invariant: `!self.entries.is_empty()` always holds (`entries[0]` is active).
    entries: Vec<CidEntry>,
    /// Coalesced sorted disjoint inclusive ranges of sequence numbers `> active_seq()`
    /// that were already retired via `retire_candidate`.
    burned_ranges: Vec<RangeInclusive<u64>>,
}

impl CidQueue {
    pub(crate) fn new(cid: ConnectionId) -> Self {
        let mut entries = Vec::with_capacity(Self::LEN);
        entries.push(CidEntry {
            sequence: 0,
            id: cid,
            reset_token: None,
        });
        Self {
            entries,
            burned_ranges: Vec::new(),
        }
    }

    fn is_burned(&self, seq: u64) -> bool {
        match self
            .burned_ranges
            .binary_search_by_key(&seq, |range| *range.start())
        {
            Ok(_) => true,
            Err(0) => false,
            Err(idx) => *self.burned_ranges[idx - 1].end() >= seq,
        }
    }

    fn insert_burned(&mut self, seq: u64) {
        let idx = match self
            .burned_ranges
            .binary_search_by_key(&seq, |range| *range.start())
        {
            Ok(_) => return,
            Err(idx) => idx,
        };
        if idx > 0 && *self.burned_ranges[idx - 1].end() >= seq {
            return;
        }
        let merge_prev = idx > 0 && self.burned_ranges[idx - 1].end().checked_add(1) == Some(seq);
        let merge_next = idx < self.burned_ranges.len()
            && seq.checked_add(1) == Some(*self.burned_ranges[idx].start());
        match (merge_prev, merge_next) {
            (true, true) => {
                let start = *self.burned_ranges[idx - 1].start();
                let end = *self.burned_ranges[idx].end();
                self.burned_ranges[idx - 1] = start..=end;
                self.burned_ranges.remove(idx);
            }
            (true, false) => {
                let start = *self.burned_ranges[idx - 1].start();
                self.burned_ranges[idx - 1] = start..=seq;
            }
            (false, true) => {
                let end = *self.burned_ranges[idx].end();
                self.burned_ranges[idx] = seq..=end;
            }
            (false, false) => {
                self.burned_ranges.insert(idx, seq..=seq);
            }
        }
    }

    fn prune_burned_up_to(&mut self, new_active: u64) {
        self.burned_ranges.retain_mut(|range| {
            if *range.end() <= new_active {
                return false;
            }
            if *range.start() <= new_active {
                let next_start = new_active.saturating_add(1);
                *range = next_start..=*range.end();
            }
            true
        });
    }

    fn burned_count_in(&self, start: u64, end_excl: u64) -> u64 {
        if start >= end_excl {
            return 0;
        }
        let end_incl = end_excl - 1;
        let mut count = 0_u64;
        for range in &self.burned_ranges {
            let r_start = *range.start();
            if r_start > end_incl {
                break;
            }
            let r_end = *range.end();
            if r_end < start {
                continue;
            }
            let lo = r_start.max(start);
            let hi = r_end.min(end_incl);
            count = count.saturating_add(hi - lo + 1);
        }
        count
    }

    fn unburned_up_to(&self, start: u64, end_excl: u64, limit: usize) -> Vec<u64> {
        let mut out = Vec::new();
        let mut cursor = start;
        for range in &self.burned_ranges {
            if cursor >= end_excl || out.len() >= limit {
                break;
            }
            let r_start = *range.start();
            let r_end = *range.end();
            if r_end < cursor {
                continue;
            }
            if r_start > cursor {
                let stop = r_start.min(end_excl);
                while cursor < stop && out.len() < limit {
                    out.push(cursor);
                    cursor += 1;
                }
            }
            if cursor >= end_excl || out.len() >= limit {
                break;
            }
            match r_end.checked_add(1) {
                Some(next) if next > cursor => cursor = next,
                None => return out,
                _ => {}
            }
        }
        while cursor < end_excl && out.len() < limit {
            out.push(cursor);
            cursor += 1;
        }
        out
    }

    /// Handle a `NEW_CONNECTION_ID` frame
    ///
    /// Returns the unretired sequence numbers to retire and the reset token of the new active
    /// CID iff any CIDs were retired.
    pub(crate) fn insert(
        &mut self,
        cid: NewConnectionId,
    ) -> Result<Option<(Vec<u64>, ResetToken)>, InsertError> {
        let orig_offset = self.active_seq();
        if cid.sequence < orig_offset {
            return Err(InsertError::Retired);
        }

        let retired_active = cid.retire_prior_to > orig_offset;
        let already_burned = self.is_burned(cid.sequence);
        if !retired_active && already_burned {
            return Ok(None);
        }

        let effective_floor = orig_offset.max(cid.retire_prior_to);
        let burned_between = self.burned_count_in(effective_floor, cid.sequence);
        if cid
            .sequence
            .saturating_sub(effective_floor)
            .saturating_sub(burned_between)
            >= Self::LEN as u64
        {
            return Err(InsertError::ExceedsLimit);
        }

        // Preserve `!self.entries.is_empty()` before mutating `self.entries`.
        let will_insert = !already_burned && (!retired_active || cid.sequence >= cid.retire_prior_to);
        if retired_active
            && !will_insert
            && !self
                .entries
                .iter()
                .any(|e| e.sequence >= cid.retire_prior_to)
        {
            return Err(InsertError::Retired);
        }

        if retired_active {
            self.entries.retain(|e| e.sequence >= cid.retire_prior_to);
        }

        if will_insert {
            let entry = CidEntry {
                sequence: cid.sequence,
                id: cid.id,
                reset_token: Some(cid.reset_token),
            };
            match self
                .entries
                .binary_search_by_key(&cid.sequence, |e| e.sequence)
            {
                Ok(idx) => self.entries[idx] = entry,
                Err(idx) => self.entries.insert(idx, entry),
            }
        }

        if !retired_active {
            return Ok(None);
        }

        let Some(&new_active) = self.entries.first() else {
            return Ok(None);
        };
        let retired = self.unburned_up_to(orig_offset, new_active.sequence, Self::LEN);
        self.prune_burned_up_to(new_active.sequence);
        let Some(reset_token) = new_active.reset_token else {
            return Ok(None);
        };
        if retired.is_empty() {
            return Ok(None);
        }
        Ok(Some((retired, reset_token)))
    }

    /// Switch to next active CID if possible, return
    /// 1) the corresponding ResetToken and 2) the unretired sequence numbers preceding it to retire
    pub(crate) fn next(&mut self) -> Option<(ResetToken, Vec<u64>)> {
        if self.entries.len() < 2 {
            return None;
        }
        let orig_offset = self.entries[0].sequence;
        let new_active = self.entries[1];
        let reset_token = new_active.reset_token?;
        let retired = self.unburned_up_to(orig_offset, new_active.sequence, Self::LEN);
        self.entries.remove(0);
        self.prune_burned_up_to(new_active.sequence);
        Some((reset_token, retired))
    }

    /// Non-destructively reserve an unused spare remote CID `(sequence, cid)`
    /// for candidate path pre-validation without disturbing the active CID.
    pub(crate) fn reserve_candidate(&self) -> Option<(u64, ConnectionId)> {
        let spare = self.entries.get(1)?;
        spare.reset_token?;
        Some((spare.sequence, spare.id))
    }

    /// Retire a burned candidate CID sequence number without disturbing the active CID.
    ///
    /// Returns `true` iff the slot was still present and is newly marked retired so the
    /// caller queues `RETIRE_CONNECTION_ID` once.
    pub(crate) fn retire_candidate(&mut self, seq: u64) -> bool {
        if seq <= self.active_seq() || self.is_burned(seq) {
            return false;
        }
        let Some(pos) = self.entries.iter().position(|e| e.sequence == seq) else {
            return false;
        };
        self.entries.remove(pos);
        self.insert_burned(seq);
        true
    }

    /// Promote a previously reserved candidate CID to active, returning its reset token
    /// and the unretired preceding sequence numbers to queue for `RETIRE_CONNECTION_ID`.
    pub(crate) fn commit_candidate(&mut self, seq: u64) -> Option<(ResetToken, Vec<u64>)> {
        if seq <= self.active_seq() {
            return None;
        }
        let pos = self.entries.iter().position(|e| e.sequence == seq)?;
        let reset_token = self.entries[pos].reset_token?;
        let orig_offset = self.active_seq();

        let retired = self.unburned_up_to(orig_offset, seq, Self::LEN);
        self.entries.drain(0..pos);
        self.prune_burned_up_to(seq);
        Some((reset_token, retired))
    }

    /// Replace the initial CID
    pub(crate) fn update_initial_cid(&mut self, cid: ConnectionId) {
        debug_assert_eq!(self.active_seq(), 0);
        if let Some(first) = self.entries.first_mut() {
            first.id = cid;
        }
    }

    /// Return active remote CID itself
    pub(crate) fn active(&self) -> ConnectionId {
        self.entries[0].id
    }

    /// Return the sequence number of active remote CID
    pub(crate) fn active_seq(&self) -> u64 {
        self.entries[0].sequence
    }

    pub(crate) const LEN: usize = 5;
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum InsertError {
    /// CID was already retired
    Retired,
    /// Sequence number violates the leading edge of the window
    ExceedsLimit,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cid(sequence: u64, retire_prior_to: u64) -> NewConnectionId {
        NewConnectionId {
            sequence,
            id: ConnectionId::new(&[0xAB; 8]),
            reset_token: ResetToken::from([0xCD; crate::RESET_TOKEN_SIZE]),
            retire_prior_to,
        }
    }

    fn initial_cid() -> ConnectionId {
        ConnectionId::new(&[0xFF; 8])
    }

    #[test]
    fn next_dense() {
        let mut q = CidQueue::new(initial_cid());
        assert!(q.next().is_none());
        assert!(q.next().is_none());

        for i in 1..CidQueue::LEN as u64 {
            q.insert(cid(i, 0)).expect("insert dense cid");
        }
        for i in 1..CidQueue::LEN as u64 {
            let (_, retire) = q.next().expect("advance dense cid");
            assert_eq!(q.active_seq(), i);
            assert_eq!(retire, vec![i - 1]);
        }
        assert!(q.next().is_none());
    }

    #[test]
    fn next_sparse() {
        let mut q = CidQueue::new(initial_cid());
        let seqs = (1..CidQueue::LEN as u64).filter(|x| x % 2 == 0);
        for i in seqs.clone() {
            q.insert(cid(i, 0)).expect("insert sparse cid");
        }
        for i in seqs {
            let (_, retire) = q.next().expect("advance sparse cid");
            assert_eq!(q.active_seq(), i);
            assert_eq!(
                retire,
                (q.active_seq().saturating_sub(2)..q.active_seq()).collect::<Vec<_>>()
            );
        }
        assert!(q.next().is_none());
    }

    #[test]
    fn wrap() {
        let mut q = CidQueue::new(initial_cid());

        for i in 1..CidQueue::LEN as u64 {
            q.insert(cid(i, 0)).expect("insert initial cid");
        }
        for _ in 1..(CidQueue::LEN as u64 - 1) {
            q.next().expect("advance before wrap");
        }
        for i in CidQueue::LEN as u64..(CidQueue::LEN as u64 + 3) {
            q.insert(cid(i, 0)).expect("insert wrapped cid");
        }
        for i in (CidQueue::LEN as u64 - 1)..(CidQueue::LEN as u64 + 3) {
            q.next().expect("advance wrapped cid");
            assert_eq!(q.active_seq(), i);
        }
        assert!(q.next().is_none());
    }

    #[test]
    fn retire_dense() {
        let mut q = CidQueue::new(initial_cid());

        for i in 1..CidQueue::LEN as u64 {
            q.insert(cid(i, 0)).expect("insert dense cid");
        }
        assert_eq!(q.active_seq(), 0);

        assert_eq!(
            q.insert(cid(4, 2))
                .expect("retire prior to 2")
                .expect("retired range")
                .0,
            vec![0, 1]
        );
        assert_eq!(q.active_seq(), 2);
        assert_eq!(q.insert(cid(4, 2)), Ok(None));

        for i in 2..(CidQueue::LEN as u64 - 1) {
            let _ = q.next().expect("advance dense");
            assert_eq!(q.active_seq(), i + 1);
            assert_eq!(q.insert(cid(i + 1, i + 1)), Ok(None));
        }

        assert!(q.next().is_none());
    }

    #[test]
    fn retire_sparse() {
        // Retiring CID 0 when CID 1 is not known should retire CID 1 as we move to CID 2
        let mut q = CidQueue::new(initial_cid());
        q.insert(cid(2, 0)).expect("insert cid 2");
        assert_eq!(
            q.insert(cid(3, 1))
                .expect("retire sparse")
                .expect("retired range")
                .0,
            vec![0, 1]
        );
        assert_eq!(q.active_seq(), 2);
    }

    #[test]
    fn retire_many() {
        let mut q = CidQueue::new(initial_cid());
        q.insert(cid(2, 0)).expect("insert cid 2");
        assert_eq!(
            q.insert(cid(1_000_000, 1_000_000))
                .expect("retire many")
                .expect("retired range")
                .0,
            (0..CidQueue::LEN as u64).collect::<Vec<_>>(),
        );
        assert_eq!(q.active_seq(), 1_000_000);
    }

    #[test]
    fn insert_limit() {
        let mut q = CidQueue::new(initial_cid());
        assert_eq!(q.insert(cid(CidQueue::LEN as u64 - 1, 0)), Ok(None));
        assert_eq!(
            q.insert(cid(CidQueue::LEN as u64, 0)),
            Err(InsertError::ExceedsLimit)
        );
    }

    #[test]
    fn insert_duplicate() {
        let mut q = CidQueue::new(initial_cid());
        q.insert(cid(0, 0)).expect("duplicate active cid");
        q.insert(cid(0, 0)).expect("duplicate active cid again");
    }

    #[test]
    fn insert_retired() {
        let mut q = CidQueue::new(initial_cid());
        assert_eq!(
            q.insert(cid(0, 0)),
            Ok(None),
            "reinserting active CID succeeds"
        );
        assert!(q.next().is_none(), "active CID isn't requeued");
        q.insert(cid(1, 0)).expect("insert cid 1");
        q.next().expect("advance to cid 1");
        assert_eq!(
            q.insert(cid(0, 0)),
            Err(InsertError::Retired),
            "previous active CID is already retired"
        );
    }

    #[test]
    fn retire_then_insert_next() {
        let mut q = CidQueue::new(initial_cid());
        for i in 1..CidQueue::LEN as u64 {
            q.insert(cid(i, 0)).expect("insert cid");
        }
        q.next().expect("advance active");
        q.insert(cid(CidQueue::LEN as u64, 0))
            .expect("insert next within window");
        assert_eq!(
            q.insert(cid(CidQueue::LEN as u64 + 1, 0)),
            Err(InsertError::ExceedsLimit)
        );
    }

    #[test]
    fn always_valid() {
        let mut q = CidQueue::new(initial_cid());
        assert!(q.next().is_none());
        assert_eq!(q.active(), initial_cid());
        assert_eq!(q.active_seq(), 0);
    }

    #[test]
    fn candidate_reserve_retire_and_commit_without_double_retirement() {
        let mut q = CidQueue::new(initial_cid());
        assert!(q.reserve_candidate().is_none());

        let cid1 = NewConnectionId {
            sequence: 1,
            id: ConnectionId::new(&[0x11; 8]),
            reset_token: ResetToken::from([0x21; crate::RESET_TOKEN_SIZE]),
            retire_prior_to: 0,
        };
        let cid2 = NewConnectionId {
            sequence: 2,
            id: ConnectionId::new(&[0x22; 8]),
            reset_token: ResetToken::from([0x32; crate::RESET_TOKEN_SIZE]),
            retire_prior_to: 0,
        };
        q.insert(cid1).expect("insert cid 1");
        q.insert(cid2).expect("insert cid 2");

        // Non-destructive reservation leaves active CID at seq 0.
        let (seq1, id1) = q.reserve_candidate().expect("reserve seq 1");
        assert_eq!(seq1, 1);
        assert_eq!(id1, cid1.id);
        assert_eq!(q.active_seq(), 0);
        assert_eq!(q.active(), initial_cid());

        // Burn seq 1 on candidate timeout; duplicate retire returns false; retransmitted
        // NEW_CONNECTION_ID(1) does not resurrect the burned slot.
        assert!(q.retire_candidate(1));
        assert!(!q.retire_candidate(1));
        assert!(!q.retire_candidate(0));
        assert_eq!(q.insert(cid1), Ok(None));
        assert_eq!(q.active_seq(), 0);

        // Next candidate reservation skips burned seq 1 and reserves seq 2.
        let (seq2, id2) = q.reserve_candidate().expect("reserve seq 2");
        assert_eq!(seq2, 2);
        assert_eq!(id2, cid2.id);

        // Committing seq 2 retires only unretired seq 0 (not already-retired seq 1).
        let (committed_tok, retired) = q.commit_candidate(2).expect("commit seq 2");
        assert_eq!(committed_tok, cid2.reset_token);
        assert_eq!(retired, vec![0]);
        assert_eq!(q.active_seq(), 2);
        assert_eq!(q.active(), cid2.id);

        // Ring buffer wrap-around after burned slot stays clean.
        for s in 3..=6 {
            let mut next_cid = cid(s, 0);
            next_cid.id = ConnectionId::new(&[s as u8; 8]);
            q.insert(next_cid).expect("insert wrapped cid");
        }
        let (seq3, _) = q.reserve_candidate().expect("reserve seq 3");
        assert_eq!(seq3, 3);
    }

    #[test]
    fn burned_cid_with_retire_prior_to_preserves_non_empty_active_entry() {
        // Reproduces peer sending NEW_CONNECTION_ID(sequence=1, retire_prior_to=1) after seq 1
        // was burned while active stayed 0 and no higher spare exists.
        let mut q = CidQueue::new(initial_cid());
        q.insert(cid(1, 0)).expect("insert seq 1");
        assert!(q.retire_candidate(1));

        assert_eq!(q.insert(cid(1, 1)), Err(InsertError::Retired));
        assert_eq!(q.active_seq(), 0);
        assert_eq!(q.active(), initial_cid());

        // When a higher unburned spare (seq 2) exists, retire_prior_to=1 advances cleanly to seq 2
        // and retires only unburned seq 0 (not already-burned seq 1).
        let cid2 = NewConnectionId {
            sequence: 2,
            id: ConnectionId::new(&[0x22; 8]),
            reset_token: ResetToken::from([0x32; crate::RESET_TOKEN_SIZE]),
            retire_prior_to: 0,
        };
        q.insert(cid2).expect("insert seq 2");
        let (retired, token) = q
            .insert(cid(1, 1))
            .expect("advance to surviving seq 2")
            .expect("must retire seq 0");
        assert_eq!(retired, vec![0]);
        assert_eq!(token, cid2.reset_token);
        assert_eq!(q.active_seq(), 2);
        assert_eq!(q.active(), cid2.id);
    }

    #[test]
    fn repeated_blackhole_burns_coalesce_and_retire_exact_unburned_seqs() {
        let mut q = CidQueue::new(initial_cid());
        for seq in 1..=200_u64 {
            q.insert(cid(seq, 0)).expect("replenish candidate cid");
            assert!(q.retire_candidate(seq));
        }
        assert_eq!(
            q.burned_ranges.len(),
            1,
            "contiguous burned sequences must coalesce into a single range"
        );
        assert_eq!(q.burned_ranges[0], 1..=200);
        assert_eq!(q.active_seq(), 0);

        // 1) next() skips burned 1..=200 and retires only unburned seq 0.
        let mut q_next = CidQueue::new(initial_cid());
        for seq in 1..=200_u64 {
            q_next.insert(cid(seq, 0)).expect("insert");
            assert!(q_next.retire_candidate(seq));
        }
        q_next.insert(cid(201, 0)).expect("insert 201");
        let (_, retired_next) = q_next.next().expect("advance to 201");
        assert_eq!(retired_next, vec![0]);
        assert_eq!(q_next.active_seq(), 201);
        assert!(q_next.burned_ranges.is_empty());

        // 2) commit_candidate(202) skips burned 1..=200 and retires exact unburned [0, 201].
        let mut q_commit = CidQueue::new(initial_cid());
        for seq in 1..=200_u64 {
            q_commit.insert(cid(seq, 0)).expect("insert");
            assert!(q_commit.retire_candidate(seq));
        }
        q_commit.insert(cid(201, 0)).expect("insert 201");
        q_commit.insert(cid(202, 0)).expect("insert 202");
        let (_, retired_commit) = q_commit.commit_candidate(202).expect("commit 202");
        assert_eq!(retired_commit, vec![0, 201]);
        assert_eq!(q_commit.active_seq(), 202);
        assert!(q_commit.burned_ranges.is_empty());

        // 3) insert(sequence=203, retire_prior_to=203) retires exact unburned [0, 201, 202]
        // without re-retiring burned 1..=200 or dropping unburned entries >= Self::LEN.
        q.insert(cid(201, 0)).expect("insert 201");
        q.insert(cid(202, 0)).expect("insert 202");
        let (retired_insert, _) = q
            .insert(cid(203, 203))
            .expect("insert 203 retiring prior")
            .expect("retired list");
        assert_eq!(retired_insert, vec![0, 201, 202]);
        assert_eq!(q.active_seq(), 203);
        assert!(q.burned_ranges.is_empty());
    }
}
