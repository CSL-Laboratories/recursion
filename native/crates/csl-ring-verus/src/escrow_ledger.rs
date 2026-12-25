//! Each id names one indivisible unit. Terminal tokens remain tombstones so
//! neither replay nor an interrupted dispatch can recreate spending authority.

use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum EvidenceLevel {
    L1 = 1,
    L2 = 2,
    L3 = 3,
    L4 = 4,
    L5 = 5,
}

impl TryFrom<u8> for EvidenceLevel {
    type Error = EscrowError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::L1),
            2 => Ok(Self::L2),
            3 => Ok(Self::L3),
            4 => Ok(Self::L4),
            5 => Ok(Self::L5),
            _ => Err(EscrowError::Evidence),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EscrowState {
    Avail,
    Transit,
    Reserved,
    Quarantined,
    Committed,
    Forfeited,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EscrowEvent {
    Mint,
    Reserve,
    Dispatch,
    Quarantine,
    Commit,
    Forfeit,
    Timeout,
    Sigkill,
    ReleaseAtLevel,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EscrowError {
    Duplicate,
    Unknown,
    Transition,
    Evidence,
    CardMismatch,
    Conservation,
    Exhausted,
}

impl EscrowError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Duplicate => "E_CUA_DUP_CAP_ID",
            Self::Unknown => "E_CUA_UNKNOWN_CAP_ID",
            Self::Transition => "E_CUA_INVALID_TRANSITION",
            Self::Evidence => "E_CUA_INSUFFICIENT_EVIDENCE",
            Self::CardMismatch => "E_CUA_CARD_MISMATCH",
            Self::Conservation => "E_CUA_CONSERVATION_VIOLATION",
            Self::Exhausted => "E_CUA_EXHAUSTED",
        }
    }
}

pub type CardHash = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EscrowToken {
    pub token_id: u64,
    pub state: EscrowState,
    pub approved_hash: CardHash,
    pub minimum_level: EvidenceLevel,
}

impl EscrowToken {
    pub fn is_terminal(&self) -> bool {
        matches!(self.state, EscrowState::Committed | EscrowState::Forfeited)
    }

    fn transition(&self, event: EscrowEvent) -> Result<EscrowState, EscrowError> {
        use EscrowEvent::*;
        use EscrowState::*;
        match (self.state, event) {
            (Avail, Reserve) => Ok(Reserved),
            (Reserved, Dispatch) => Ok(Transit),
            (Transit, Quarantine) => Ok(Quarantined),
            (Transit, Commit) => Ok(Committed),
            (Reserved | Transit | Quarantined, Forfeit | Timeout | Sigkill) => Ok(Forfeited),
            // A bare ReleaseAtLevel event carries no proof. Mint requires a new id.
            _ => Err(EscrowError::Transition),
        }
    }

    fn release(
        &self,
        level: EvidenceLevel,
        evidence: EvidenceLevel,
        card_hash: &CardHash,
    ) -> Result<EscrowState, EscrowError> {
        if self.state != EscrowState::Quarantined {
            return Err(EscrowError::Transition);
        }
        if level < self.minimum_level || evidence < level {
            return Err(EscrowError::Evidence);
        }
        if card_hash != &self.approved_hash {
            return Err(EscrowError::CardMismatch);
        }
        Ok(EscrowState::Committed)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EscrowCounts {
    pub issued: u64,
    pub avail: u64,
    pub transit: u64,
    pub reserved: u64,
    pub quarantined: u64,
    pub committed: u64,
    pub forfeited: u64,
}

impl EscrowCounts {
    pub fn conserved(&self) -> bool {
        let buckets = [
            self.avail,
            self.transit,
            self.reserved,
            self.quarantined,
            self.committed,
            self.forfeited,
        ];
        buckets.into_iter().try_fold(0u64, u64::checked_add) == Some(self.issued)
    }

    fn bucket(&mut self, state: EscrowState) -> &mut u64 {
        match state {
            EscrowState::Avail => &mut self.avail,
            EscrowState::Transit => &mut self.transit,
            EscrowState::Reserved => &mut self.reserved,
            EscrowState::Quarantined => &mut self.quarantined,
            EscrowState::Committed => &mut self.committed,
            EscrowState::Forfeited => &mut self.forfeited,
        }
    }

    fn credit(&mut self, state: EscrowState) -> Result<(), EscrowError> {
        let dest = self.bucket(state);
        *dest = dest.checked_add(1).ok_or(EscrowError::Exhausted)?;
        Ok(())
    }

    /// Stage both counters privately. No observable half transition on refusal.
    fn transfer(mut self, from: Option<EscrowState>, to: EscrowState) -> Result<Self, EscrowError> {
        if !self.conserved() {
            return Err(EscrowError::Conservation);
        }
        if let Some(state) = from {
            let src = self.bucket(state);
            *src = src.checked_sub(1).ok_or(EscrowError::Conservation)?;
        } else {
            self.issued = self.issued.checked_add(1).ok_or(EscrowError::Exhausted)?;
        }
        self.credit(to)?;
        if !self.conserved() {
            return Err(EscrowError::Conservation);
        }
        Ok(self)
    }
}

#[derive(Debug, Default)]
pub struct EscrowLedger {
    tokens: BTreeMap<u64, EscrowToken>,
    counts: EscrowCounts,
}

impl EscrowLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn counts(&self) -> EscrowCounts {
        self.counts
    }

    pub fn token(&self, token_id: u64) -> Result<&EscrowToken, EscrowError> {
        self.tokens.get(&token_id).ok_or(EscrowError::Unknown)
    }

    pub fn state_of(&self, token_id: u64) -> Result<EscrowState, EscrowError> {
        Ok(self.token(token_id)?.state)
    }

    pub fn mint(
        &mut self,
        token_id: u64,
        approved_hash: CardHash,
    ) -> Result<EscrowToken, EscrowError> {
        self.mint_at_level(token_id, approved_hash, EvidenceLevel::L1)
    }

    pub fn mint_at_level(
        &mut self,
        token_id: u64,
        approved_hash: CardHash,
        minimum_level: EvidenceLevel,
    ) -> Result<EscrowToken, EscrowError> {
        use std::collections::btree_map::Entry;
        let Entry::Vacant(slot) = self.tokens.entry(token_id) else {
            return Err(EscrowError::Duplicate);
        };
        let token = EscrowToken {
            token_id,
            approved_hash,
            minimum_level,
            state: EscrowState::Avail,
        };
        let next = self.counts.transfer(None, token.state)?;
        slot.insert(token);
        self.counts = next;
        Ok(token)
    }

    fn update(
        &mut self,
        token_id: u64,
        decide: impl FnOnce(&EscrowToken) -> Result<EscrowState, EscrowError>,
    ) -> Result<EscrowState, EscrowError> {
        let token = self.tokens.get_mut(&token_id).ok_or(EscrowError::Unknown)?;
        let to = decide(token)?;
        let next = self.counts.transfer(Some(token.state), to)?;
        token.state = to;
        self.counts = next;
        Ok(to)
    }

    pub fn apply(&mut self, token_id: u64, event: EscrowEvent) -> Result<EscrowState, EscrowError> {
        self.update(token_id, |token| token.transition(event))
    }

    pub fn forfeit(&mut self, token_id: u64) -> Result<EscrowState, EscrowError> {
        self.apply(token_id, EscrowEvent::Forfeit)
    }

    pub fn release_at_level(
        &mut self,
        token_id: u64,
        level: EvidenceLevel,
        evidence: EvidenceLevel,
        card_hash: CardHash,
    ) -> Result<EscrowState, EscrowError> {
        self.update(token_id, |token| token.release(level, evidence, &card_hash))
    }

    /// Independently recount the keyed tokens as well as checking the sum.
    pub fn conserved(&self) -> bool {
        if !self.counts.conserved() || self.tokens.len() as u64 != self.counts.issued {
            return false;
        }
        let mut actual = EscrowCounts {
            issued: self.counts.issued,
            ..EscrowCounts::default()
        };
        for (id, token) in &self.tokens {
            if token.token_id != *id || actual.credit(token.state).is_err() {
                return false;
            }
        }
        actual == self.counts
    }

    /// A dispatch without a durable outcome may already have taken effect.
    pub fn forfeit_interrupted(&mut self) -> Result<u64, EscrowError> {
        if !self.conserved() {
            return Err(EscrowError::Conservation);
        }
        let interrupted = self.counts.transit;
        for token in self.tokens.values_mut() {
            if token.state == EscrowState::Transit {
                token.state = EscrowState::Forfeited;
            }
        }
        self.counts.transit = 0;
        self.counts.forfeited += interrupted;
        Ok(interrupted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use EscrowEvent::*;
    use EvidenceLevel::*;

    #[test]
    fn no_refund_or_replay() -> Result<(), EscrowError> {
        let mut ledger = EscrowLedger::new();
        for (event, id) in [(Timeout, 1), (Sigkill, 2), (Forfeit, 3)] {
            ledger.mint(id, [1; 32])?;
            ledger.apply(id, Reserve)?;
            if id != 1 {
                ledger.apply(id, Dispatch)?;
            }
            assert_eq!(ledger.apply(id, event)?, EscrowState::Forfeited);
            assert!(ledger.mint(id, [1; 32]).is_err());
            assert!(ledger.apply(id, Reserve).is_err());
            assert_eq!(ledger.counts().avail, 0);
            assert!(ledger.conserved());
        }
        Ok(())
    }

    #[test]
    fn evidence_binds_to_approval() -> Result<(), EscrowError> {
        let mut ledger = EscrowLedger::new();
        ledger.mint_at_level(0, [2; 32], L3)?;
        for event in [Reserve, Dispatch, Quarantine] {
            ledger.apply(0, event)?;
        }
        let before = ledger.counts();
        for event in [Mint, ReleaseAtLevel, Commit] {
            assert!(ledger.apply(0, event).is_err());
        }
        assert!(ledger.release_at_level(0, L2, L5, [2; 32]).is_err());
        assert!(ledger.release_at_level(0, L3, L2, [2; 32]).is_err());
        assert!(ledger.release_at_level(0, L3, L4, [0; 32]).is_err());
        assert_eq!(before, ledger.counts());
        assert_eq!(
            ledger.release_at_level(0, L3, L4, [2; 32])?,
            EscrowState::Committed
        );
        assert!(ledger.forfeit(0).is_err());
        assert!(ledger.conserved());
        Ok(())
    }
}
