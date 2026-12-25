//! PV-06 and PV-07. Balances count units across distinct token ids.
use vstd::prelude::*;

verus! {

pub struct Escrow {
    pub avail: nat,
    pub transit: nat,
    pub reserved: nat,
    pub quarantined: nat,
    pub committed: nat,
    pub forfeited: nat,
    pub issued: nat,
}

pub enum Ev {
    Mint(nat),
    Reserve(nat),
    Dispatch(nat),
    Quarantine(nat),
    Commit(nat),
    // Explicit loss, timeout and SIGKILL have the same effect per source.
    ForfeitReserved(nat),
    ForfeitTransit(nat),
    ForfeitQuarantined(nat),
    ForfeitTimeout(nat),
    ForfeitSigkill(nat),
    ForfeitInterrupted,
}

pub open spec fn conserved(g: Escrow) -> bool {
    g.avail + g.transit + g.reserved + g.quarantined + g.committed + g.forfeited == g.issued
}

pub open spec fn enabled(g: Escrow, ev: Ev) -> bool {
    match ev {
        Ev::Mint(n) => n > 0,
        Ev::Reserve(n) => 0 < n <= g.avail,
        Ev::Dispatch(n) => 0 < n <= g.reserved,
        Ev::Quarantine(n) => 0 < n <= g.transit,
        Ev::Commit(n) => 0 < n <= g.transit,
        Ev::ForfeitReserved(n) => 0 < n <= g.reserved,
        Ev::ForfeitTransit(n) => 0 < n <= g.transit,
        Ev::ForfeitQuarantined(n) => 0 < n <= g.quarantined,
        Ev::ForfeitTimeout(n) => 0 < n <= g.transit,
        Ev::ForfeitSigkill(n) => 0 < n <= g.transit,
        Ev::ForfeitInterrupted => g.reserved + g.transit + g.quarantined > 0,
    }
}

// A rejected operation leaves every balance unchanged. Check the source
// before each subtraction so that a cast to nat never masks an overdraft.
pub open spec fn step(g: Escrow, ev: Ev) -> Escrow {
    if !enabled(g, ev) {
        g
    } else {
        match ev {
            Ev::Mint(n) => Escrow { avail: g.avail + n, issued: g.issued + n, ..g },
            Ev::Reserve(n) => Escrow {
                avail: (g.avail - n) as nat, reserved: g.reserved + n, ..g
            },
            Ev::Dispatch(n) => Escrow {
                reserved: (g.reserved - n) as nat, transit: g.transit + n, ..g
            },
            Ev::Quarantine(n) => Escrow {
                transit: (g.transit - n) as nat, quarantined: g.quarantined + n, ..g
            },
            Ev::Commit(n) => Escrow {
                transit: (g.transit - n) as nat, committed: g.committed + n, ..g
            },
            Ev::ForfeitReserved(n) => Escrow {
                reserved: (g.reserved - n) as nat, forfeited: g.forfeited + n, ..g
            },
            Ev::ForfeitTransit(n) => Escrow {
                transit: (g.transit - n) as nat, forfeited: g.forfeited + n, ..g
            },
            Ev::ForfeitQuarantined(n) => Escrow {
                quarantined: (g.quarantined - n) as nat, forfeited: g.forfeited + n, ..g
            },
            Ev::ForfeitTimeout(n) => Escrow {
                transit: (g.transit - n) as nat, forfeited: g.forfeited + n, ..g
            },
            Ev::ForfeitSigkill(n) => Escrow {
                transit: (g.transit - n) as nat, forfeited: g.forfeited + n, ..g
            },
            Ev::ForfeitInterrupted => Escrow {
                reserved: 0, transit: 0, quarantined: 0,
                forfeited: g.forfeited + g.reserved + g.transit + g.quarantined, ..g
            },
        }
    }
}

// PV-06. Include rejected events in the induction step.
#[verifier::rlimit(30)]
pub proof fn lemma_step_conserves(g: Escrow, ev: Ev)
    requires
        conserved(g),
    ensures
        conserved(step(g, ev)),
        !enabled(g, ev) ==> step(g, ev) == g,
        !(ev is Mint) ==> step(g, ev).issued == g.issued,
        step(g, ev).committed >= g.committed,
        step(g, ev).forfeited >= g.forfeited,
{
    match ev {
        Ev::Mint(_) => {},
        Ev::Reserve(n) => { assert(enabled(g, ev) ==> n <= g.avail); },
        Ev::Dispatch(n) => { assert(enabled(g, ev) ==> n <= g.reserved); },
        Ev::Quarantine(n) => { assert(enabled(g, ev) ==> n <= g.transit); },
        Ev::Commit(n) => { assert(enabled(g, ev) ==> n <= g.transit); },
        Ev::ForfeitReserved(n) => { assert(enabled(g, ev) ==> n <= g.reserved); },
        Ev::ForfeitTransit(n) => { assert(enabled(g, ev) ==> n <= g.transit); },
        Ev::ForfeitQuarantined(n) => { assert(enabled(g, ev) ==> n <= g.quarantined); },
        Ev::ForfeitTimeout(n) => { assert(enabled(g, ev) ==> n <= g.transit); },
        Ev::ForfeitSigkill(n) => { assert(enabled(g, ev) ==> n <= g.transit); },
        Ev::ForfeitInterrupted => {},
    }
}

#[verifier::rlimit(30)]
pub proof fn lemma_zero_refund(g: Escrow, ev: Ev)
    ensures
        !(ev is Mint) ==> step(g, ev).avail <= g.avail,
        !(ev is Mint) && !(ev is Reserve) ==> step(g, ev).avail == g.avail,
{
    if enabled(g, ev) && !(ev is Mint) {
        if ev is Reserve {
            assert(step(g, ev).avail < g.avail);
        } else {
            assert(step(g, ev).avail == g.avail);
        }
    }
}

#[verifier::rlimit(30)]
pub proof fn lemma_forfeit_absorbs_timeout(g: Escrow, n: nat)
    requires
        conserved(g),
        0 < n <= g.transit,
    ensures
        conserved(step(g, Ev::ForfeitTimeout(n))),
        step(g, Ev::ForfeitTimeout(n)).transit + n == g.transit,
        step(g, Ev::ForfeitTimeout(n)).forfeited == g.forfeited + n,
        step(g, Ev::ForfeitTimeout(n)).avail == g.avail,
        step(g, Ev::ForfeitTransit(n)) == step(g, Ev::ForfeitTimeout(n)),
        step(g, Ev::ForfeitSigkill(n)) == step(g, Ev::ForfeitTimeout(n)),
        step(g, Ev::ForfeitSigkill(n)).forfeited > g.forfeited,
{
    lemma_step_conserves(g, Ev::ForfeitTimeout(n));
    assert(enabled(g, Ev::ForfeitSigkill(n)));
}

// Native forfeit_interrupted drains Transit. The full model step also
// forfeits each reserved and quarantined unit through the per-token API.
#[verifier::rlimit(30)]
pub proof fn lemma_forfeit_interrupted_conserves(g: Escrow)
    requires conserved(g),
    ensures
        conserved(step(g, Ev::ForfeitInterrupted)),
        step(g, Ev::ForfeitInterrupted).issued == g.issued,
        step(g, Ev::ForfeitInterrupted).avail == g.avail,
        step(g, Ev::ForfeitInterrupted).committed == g.committed,
        step(g, Ev::ForfeitInterrupted).reserved == 0,
        step(g, Ev::ForfeitInterrupted).transit == 0,
        step(g, Ev::ForfeitInterrupted).quarantined == 0,
        step(g, Ev::ForfeitInterrupted).forfeited
            == g.forfeited + g.reserved + g.transit + g.quarantined,
        step(g, Ev::ForfeitInterrupted) == step(
            step(step(g, Ev::ForfeitTransit(g.transit)), Ev::ForfeitReserved(g.reserved)),
            Ev::ForfeitQuarantined(g.quarantined)),
{
    lemma_step_conserves(g, Ev::ForfeitInterrupted);
    lemma_zero_refund(g, Ev::ForfeitInterrupted);
    if !enabled(g, Ev::ForfeitInterrupted) {
        assert(g.reserved == 0 && g.transit == 0 && g.quarantined == 0);
    }
    let swept = step(g, Ev::ForfeitTransit(g.transit));
    assert(swept.transit == 0 && swept.forfeited == g.forfeited + g.transit);
    let next = step(swept, Ev::ForfeitReserved(g.reserved));
    assert(next.reserved == 0 && next.forfeited == swept.forfeited + g.reserved);
    let end = step(next, Ev::ForfeitQuarantined(g.quarantined));
    assert(end.quarantined == 0 && end.forfeited == next.forfeited + g.quarantined);
    assert(end == step(g, Ev::ForfeitInterrupted));
}

// PV-07. Levels are the repr(u8) ordinals used at the ledger boundary.
pub spec const L1: nat = 1;
pub spec const L2: nat = 2;
pub spec const L3: nat = 3;
pub spec const L4: nat = 4;
pub spec const L5: nat = 5;

pub open spec fn release_checks(minimum: nat, requested: nat, evidence: nat, hash_eq: bool) -> bool {
    L1 <= minimum <= requested <= L5 && evidence >= requested && hash_eq
}

#[verifier::rlimit(30)]
pub exec fn exec_check_release(
    min_level: u8, req_level: u8, evidence: u8, hash_eq: bool,
) -> (ok: bool)
    ensures
        ok <==> (1 <= min_level && min_level <= req_level && req_level <= 5
            && evidence >= req_level && hash_eq),
        ok <==> release_checks(min_level as nat, req_level as nat, evidence as nat, hash_eq),
{
    1 <= min_level && min_level <= req_level && req_level <= 5 && evidence >= req_level && hash_eq
}

pub struct EscrowRecord {
    pub evidence: nat,
    pub card_hash: nat,
    pub approved_hash: nat,
    pub level: nat,
}

pub open spec fn can_release_at_level(rec: EscrowRecord, level: nat) -> bool {
    release_checks(rec.level, level, rec.evidence, rec.card_hash == rec.approved_hash)
}

// Each successful decision transfers exactly one quarantined token.
pub open spec fn release_step(g: Escrow, rec: EscrowRecord, level: nat) -> Escrow {
    if g.quarantined > 0 && can_release_at_level(rec, level) {
        Escrow { quarantined: (g.quarantined - 1) as nat, committed: g.committed + 1, ..g }
    } else {
        g
    }
}

#[verifier::rlimit(30)]
pub proof fn lemma_release_level_monotone(g: Escrow, rec: EscrowRecord, lo: nat, hi: nat)
    requires
        L1 <= rec.level <= lo <= hi <= L5,
    ensures
        can_release_at_level(rec, hi) ==> can_release_at_level(rec, lo),
        release_step(g, rec, hi).committed <= release_step(g, rec, lo).committed,
        release_step(g, rec, hi).quarantined >= release_step(g, rec, lo).quarantined,
        release_step(g, rec, hi) != g ==> release_step(g, rec, hi) == release_step(g, rec, lo),
{
    if release_step(g, rec, hi) != g {
        assert(g.quarantined > 0 && rec.evidence >= hi);
        assert(can_release_at_level(rec, lo));
    }
}

#[verifier::rlimit(30)]
pub proof fn lemma_release_requires_evidence_and_hash(g: Escrow, rec: EscrowRecord, level: nat)
    requires conserved(g),
    ensures
        conserved(release_step(g, rec, level)),
        release_step(g, rec, level).issued == g.issued,
        release_step(g, rec, level).avail == g.avail,
        (release_step(g, rec, level) != g) <==> (g.quarantined > 0 && can_release_at_level(rec, level)),
        release_step(g, rec, level) != g ==> (
            release_step(g, rec, level).committed == g.committed + 1
            && release_step(g, rec, level).quarantined + 1 == g.quarantined
            && L1 <= rec.level <= level <= L5
            && rec.evidence >= level && rec.card_hash == rec.approved_hash),
        (rec.card_hash != rec.approved_hash || rec.evidence < level || level < rec.level)
            ==> release_step(g, rec, level) == g,
{
    let after = release_step(g, rec, level);
    if g.quarantined > 0 && can_release_at_level(rec, level) {
        assert(after.quarantined + after.committed == g.quarantined + g.committed);
        assert(after.committed > g.committed);
    } else {
        assert(after == g);
    }
}

pub open spec fn empty_ledger() -> Escrow {
    Escrow {
        avail: 0, transit: 0, reserved: 0, quarantined: 0, committed: 0, forfeited: 0, issued: 0,
    }
}

#[verifier::rlimit(30)]
pub proof fn witness_escrow_ledger()
    ensures
        conserved(step(empty_ledger(), Ev::Mint(4))),
        step(empty_ledger(), Ev::Mint(4)).avail == 4,
        L1 == 1 && L2 == 2 && L3 == 3 && L4 == 4 && L5 == 5,
{
    let start = empty_ledger();
    assert(conserved(start) && enabled(start, Ev::Mint(4)));
    lemma_step_conserves(start, Ev::Mint(4));
    let minted = step(start, Ev::Mint(4));
    assert(enabled(minted, Ev::Reserve(4)));
    let held = step(minted, Ev::Reserve(4));
    assert(enabled(held, Ev::ForfeitReserved(1)));
    lemma_step_conserves(held, Ev::ForfeitReserved(1));
    lemma_zero_refund(held, Ev::ForfeitReserved(1));
    assert(step(held, Ev::ForfeitReserved(1)).reserved == 3);
    assert(enabled(held, Ev::Dispatch(4)));
    let sent = step(held, Ev::Dispatch(4));
    assert(conserved(sent) && sent.transit == 4);
    lemma_forfeit_absorbs_timeout(sent, 1);
    lemma_zero_refund(sent, Ev::ForfeitSigkill(1));
    let lost = step(step(sent, Ev::ForfeitTimeout(1)), Ev::ForfeitSigkill(1));
    assert(enabled(lost, Ev::Commit(1)));
    let paid = step(lost, Ev::Commit(1));
    assert(enabled(paid, Ev::Quarantine(1)));
    let frozen = step(paid, Ev::Quarantine(1));
    assert(enabled(frozen, Ev::ForfeitQuarantined(1)));
    lemma_step_conserves(frozen, Ev::ForfeitQuarantined(1));
    lemma_zero_refund(frozen, Ev::ForfeitQuarantined(1));
    let end = step(frozen, Ev::ForfeitQuarantined(1));
    assert(conserved(end) && end.committed == 1 && end.forfeited == 3 && end.avail == 0);
    assert(!enabled(end, Ev::Reserve(1)) && step(end, Ev::Reserve(1)) == end);

    let mixed = Escrow {
        avail: 1, reserved: 1, transit: 2, quarantined: 1, committed: 1, forfeited: 1, issued: 7,
    };
    assert(conserved(mixed) && enabled(mixed, Ev::ForfeitInterrupted));
    lemma_forfeit_interrupted_conserves(mixed);
    let swept = step(mixed, Ev::ForfeitInterrupted);
    assert(swept.forfeited == 5 && swept.avail == 1 && swept.committed == 1);
    lemma_forfeit_interrupted_conserves(swept);
    assert(!enabled(swept, Ev::ForfeitInterrupted) && step(swept, Ev::ForfeitInterrupted) == swept);

    let rec = EscrowRecord { evidence: L4, card_hash: 17, approved_hash: 17, level: L2 };
    let wrong = EscrowRecord { card_hash: 18, ..rec };
    assert(conserved(frozen) && frozen.quarantined == 1);
    lemma_release_level_monotone(frozen, rec, L2, L4);
    lemma_release_requires_evidence_and_hash(frozen, wrong, L4);
    lemma_release_requires_evidence_and_hash(frozen, rec, L4);
    assert(release_step(frozen, wrong, L4) == frozen);
    assert(release_step(frozen, rec, L1) == frozen && release_step(frozen, rec, L5) == frozen);
    let released = release_step(frozen, rec, L4);
    assert(released == release_step(frozen, rec, L2));
    assert(conserved(released) && released.quarantined == 0 && released.committed == 2);
    assert(release_step(released, rec, L4) == released);
}

} // verus!

#[test]
fn refine_pv06_conservation_and_zero_refund() {
    use csl_ring_verus::escrow_ledger::{
        EscrowCounts, EscrowEvent::*, EscrowLedger,
        EscrowState::{self, Forfeited, Quarantined, Reserved, Transit},
    };

    let hold = |ledger: &mut EscrowLedger, id: u64, state: EscrowState| {
        ledger.mint(id, [1; 32]).unwrap();
        assert_eq!(ledger.apply(id, Reserve).unwrap(), Reserved);
        if state != Reserved {
            assert_eq!(ledger.apply(id, Dispatch).unwrap(), Transit);
        }
        if state == Quarantined {
            assert_eq!(ledger.apply(id, Quarantine).unwrap(), Quarantined);
        }
        assert_eq!(ledger.state_of(id).unwrap(), state);
        assert!(ledger.conserved());
    };
    for state in [Reserved, Transit, Quarantined] {
        for loss in [Forfeit, Timeout, Sigkill] {
            let mut ledger = EscrowLedger::new();
            hold(&mut ledger, 1, state);
            assert_eq!(ledger.apply(1, loss).unwrap(), Forfeited);
            let expected = EscrowCounts { issued: 1, forfeited: 1, ..Default::default() };
            assert_eq!(ledger.counts(), expected);
            assert!(ledger.apply(1, Reserve).is_err());
            assert_eq!(ledger.counts(), expected);
            assert!(ledger.conserved());
        }
    }

    // Match the mixed witness, including both terminal states and an available unit.
    let mut ledger = EscrowLedger::new();
    ledger.mint(0, [1; 32]).unwrap();
    hold(&mut ledger, 1, Reserved);
    hold(&mut ledger, 2, Transit);
    hold(&mut ledger, 3, Transit);
    hold(&mut ledger, 4, Quarantined);
    hold(&mut ledger, 5, Transit);
    assert_eq!(ledger.apply(5, Commit).unwrap(), EscrowState::Committed);
    hold(&mut ledger, 6, Transit);
    assert_eq!(ledger.forfeit(6).unwrap(), Forfeited);
    let mixed = EscrowCounts {
        avail: 1, reserved: 1, transit: 2, quarantined: 1, committed: 1, forfeited: 1, issued: 7,
    };
    assert_eq!(ledger.counts(), mixed);
    assert_eq!(ledger.forfeit_interrupted().unwrap(), mixed.transit);
    assert_eq!(ledger.counts(), EscrowCounts { transit: 0, forfeited: 3, ..mixed });
    assert_eq!(ledger.state_of(1).unwrap(), Reserved);
    assert_eq!(ledger.state_of(4).unwrap(), Quarantined);
    assert!(ledger.conserved());

    // Complete ForfeitInterrupted with the two remaining per-token losses.
    assert_eq!(ledger.forfeit(1).unwrap(), Forfeited);
    assert_eq!(ledger.counts(), EscrowCounts { transit: 0, reserved: 0, forfeited: 4, ..mixed });
    assert_eq!(ledger.forfeit(4).unwrap(), Forfeited);
    assert_eq!(ledger.forfeit_interrupted().unwrap(), 0);
    for id in 1..=4 {
        assert_eq!(ledger.state_of(id).unwrap(), Forfeited);
    }
    assert_eq!(ledger.counts(), EscrowCounts {
        reserved: 0, transit: 0, quarantined: 0,
        forfeited: mixed.forfeited + mixed.reserved + mixed.transit + mixed.quarantined, ..mixed
    });
    assert!(ledger.conserved());
}

#[test]
fn refine_pv07_release_at_level_exact_boundary() {
    use csl_ring_verus::escrow_ledger::{
        EscrowError, EscrowEvent::*, EscrowLedger, EscrowState, EvidenceLevel::{L1, L2, L3, L4, L5},
    };
    let levels = [L1, L2, L3, L4, L5];
    assert_eq!(levels.map(|level| level as u8), [1, 2, 3, 4, 5]);
    let approved = [17; 32];
    let mut wrong = approved;
    wrong[31] ^= 1;
    let id = 7;
    let frozen = |minimum| {
        let mut ledger = EscrowLedger::new();
        ledger.mint_at_level(id, approved, minimum).unwrap();
        for event in [Reserve, Dispatch, Quarantine] {
            ledger.apply(id, event).unwrap();
        }
        assert_eq!(ledger.state_of(id).unwrap(), EscrowState::Quarantined);
        ledger
    };
    let mut ledger = frozen(L4);
    let before = ledger.counts();
    assert_eq!(ledger.release_at_level(id, L4, L3, approved), Err(EscrowError::Evidence));
    assert_eq!(ledger.release_at_level(id, L4, L4, wrong), Err(EscrowError::CardMismatch));
    assert_eq!(ledger.counts(), before);
    assert_eq!(ledger.release_at_level(id, L4, L4, approved), Ok(EscrowState::Committed));
    assert_eq!(ledger.release_at_level(id, L4, L4, approved), Err(EscrowError::Transition));
    assert!(ledger.conserved());

    for min in levels {
        for req in levels {
            for ev in levels {
                for eq in [false, true] {
                    let mut ledger = frozen(min);
                    let card = if eq { approved } else { wrong };
                    let ok = exec_check_release(min as u8, req as u8, ev as u8, eq);
                    let result = ledger.release_at_level(id, req, ev, card);
                    assert_eq!(result.is_ok(), ok, "{min:?} {req:?} {ev:?} {eq}");
                    assert_eq!(ledger.counts().committed, u64::from(ok));
                    assert_eq!(ledger.counts().quarantined, u64::from(!ok));
                    assert!(ledger.conserved());
                }
            }
        }
    }
    assert!(!exec_check_release(0, 1, 1, true));
    assert!(!exec_check_release(1, 6, 6, true));
}
