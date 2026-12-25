---------------------------- MODULE LeaseCommitPoint ----------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS Slabs, MaxEpoch, MaxPins, MaxCrashes, MaxSeq
VARIABLES st, ep, cur, pins, retired, commits, crashed, crashes,
          nextSeq, slabSeq, committedSeqs, deliveredSeqs

vars == <<st, ep, cur, pins, retired, commits, crashed, crashes,
          nextSeq, slabSeq, committedSeqs, deliveredSeqs>>

Init ==
    /\ st = [s \in Slabs |-> "free"]
    /\ ep = [s \in Slabs |-> 0]
    /\ cur = 1
    /\ pins = [e \in 0..MaxEpoch |-> 0]
    /\ retired = 0
    /\ commits = [s \in Slabs |-> 0]
    /\ crashed = FALSE
    /\ crashes = 0
    /\ nextSeq = 1
    /\ slabSeq = [s \in Slabs |-> 0]
    /\ committedSeqs = {}
    /\ deliveredSeqs = {}

Acquire(s) ==
    /\ ~crashed
    /\ st[s] = "free"
    /\ nextSeq <= MaxSeq
    /\ st' = [st EXCEPT ![s] = "leased"]
    /\ ep' = [ep EXCEPT ![s] = cur]
    /\ slabSeq' = [slabSeq EXCEPT ![s] = nextSeq]
    /\ nextSeq' = nextSeq + 1
    /\ UNCHANGED <<cur, pins, retired, commits, crashed, crashes, committedSeqs, deliveredSeqs>>

Write(s) ==
    /\ ~crashed
    /\ st[s] = "leased"
    /\ st' = [st EXCEPT ![s] = "written"]
    /\ UNCHANGED <<ep, cur, pins, retired, commits, crashed, crashes,
                   nextSeq, slabSeq, committedSeqs, deliveredSeqs>>

Commit(s) ==
    /\ ~crashed
    /\ st[s] = "written"
    /\ ep[s] = cur
    /\ slabSeq[s] \notin committedSeqs
    /\ st' = [st EXCEPT ![s] = "committed"]
    /\ commits' = [commits EXCEPT ![s] = @ + 1]
    /\ committedSeqs' = committedSeqs \cup {slabSeq[s]}
    /\ UNCHANGED <<ep, cur, pins, retired, crashed, crashes, nextSeq, slabSeq, deliveredSeqs>>

Deliver(s) ==
    /\ ~crashed
    /\ st[s] = "committed"
    /\ slabSeq[s] \in committedSeqs
    /\ slabSeq[s] \notin deliveredSeqs
    /\ deliveredSeqs' = deliveredSeqs \cup {slabSeq[s]}
    /\ UNCHANGED <<st, ep, cur, pins, retired, commits, crashed, crashes,
                   nextSeq, slabSeq, committedSeqs>>

Abort(s) ==
    /\ ~crashed
    /\ st[s] \in {"leased", "written"}
    /\ ep[s] # cur
    /\ st' = [st EXCEPT ![s] = "free"]
    /\ slabSeq' = [slabSeq EXCEPT ![s] = 0]
    /\ UNCHANGED <<ep, cur, pins, retired, commits, crashed, crashes,
                   nextSeq, committedSeqs, deliveredSeqs>>

Pin ==
    /\ ~crashed
    /\ pins[cur] < MaxPins
    /\ pins' = [pins EXCEPT ![cur] = @ + 1]
    /\ UNCHANGED <<st, ep, cur, retired, commits, crashed, crashes,
                   nextSeq, slabSeq, committedSeqs, deliveredSeqs>>

Unpin(e) ==
    /\ ~crashed
    /\ pins[e] > 0
    /\ pins' = [pins EXCEPT ![e] = @ - 1]
    /\ UNCHANGED <<st, ep, cur, retired, commits, crashed, crashes,
                   nextSeq, slabSeq, committedSeqs, deliveredSeqs>>

Advance ==
    /\ ~crashed
    /\ cur < MaxEpoch
    /\ cur' = cur + 1
    /\ UNCHANGED <<st, ep, pins, retired, commits, crashed, crashes,
                   nextSeq, slabSeq, committedSeqs, deliveredSeqs>>

Retire ==
    /\ ~crashed
    /\ retired + 1 < cur
    /\ pins[retired + 1] = 0
    /\ retired' = retired + 1
    /\ UNCHANGED <<st, ep, cur, pins, commits, crashed, crashes,
                   nextSeq, slabSeq, committedSeqs, deliveredSeqs>>

Reclaim(s) ==
    /\ ~crashed
    /\ st[s] = "committed"
    /\ slabSeq[s] \in deliveredSeqs
    /\ ep[s] <= retired
    /\ st' = [st EXCEPT ![s] = "free"]
    /\ commits' = [commits EXCEPT ![s] = 0]
    /\ slabSeq' = [slabSeq EXCEPT ![s] = 0]
    /\ UNCHANGED <<ep, cur, pins, retired, crashed, crashes, nextSeq, committedSeqs, deliveredSeqs>>

Crash ==
    /\ ~crashed
    /\ crashes < MaxCrashes
    /\ crashed' = TRUE
    /\ crashes' = crashes + 1
    /\ st' = [s \in Slabs |-> IF st[s] \in {"leased", "written"} THEN "free" ELSE st[s]]
    /\ slabSeq' = [s \in Slabs |-> IF st[s] \in {"leased", "written"} THEN 0 ELSE slabSeq[s]]
    /\ UNCHANGED <<ep, cur, pins, retired, commits, nextSeq, committedSeqs, deliveredSeqs>>

Recover ==
    /\ crashed
    /\ crashed' = FALSE
    /\ UNCHANGED <<st, ep, cur, pins, retired, commits, crashes,
                   nextSeq, slabSeq, committedSeqs, deliveredSeqs>>

Next ==
    \/ \E s \in Slabs : Acquire(s) \/ Write(s) \/ Commit(s) \/ Deliver(s) \/ Abort(s) \/ Reclaim(s)
    \/ Pin
    \/ \E e \in 0..MaxEpoch : Unpin(e)
    \/ Advance
    \/ Retire
    \/ Crash
    \/ Recover

Spec == Init /\ [][Next]_vars /\ WF_vars(Recover) /\ (\A s \in Slabs : WF_vars(Deliver(s)))

TypeOK ==
    /\ st \in [Slabs -> {"free", "leased", "written", "committed"}]
    /\ ep \in [Slabs -> 0..MaxEpoch]
    /\ cur \in 1..MaxEpoch
    /\ pins \in [0..MaxEpoch -> 0..MaxPins]
    /\ retired \in 0..MaxEpoch
    /\ commits \in [Slabs -> 0..1]
    /\ crashed \in BOOLEAN
    /\ crashes \in 0..MaxCrashes
    /\ nextSeq \in 1..(MaxSeq + 1)
    /\ slabSeq \in [Slabs -> 0..MaxSeq]
    /\ committedSeqs \subseteq 1..MaxSeq
    /\ deliveredSeqs \subseteq 1..MaxSeq

CommitOnce == \A s \in Slabs : commits[s] <= 1
CommitPoint == deliveredSeqs \subseteq committedSeqs
NoSeqReissue == \A s \in Slabs : (st[s] \in {"leased", "written"}) =>
                    (slabSeq[s] \notin committedSeqs /\ slabSeq[s] < nextSeq)
NoReclaimPinned == \A e \in 1..retired : pins[e] = 0
RetireBelowCur == retired < cur

RetireMonotone == [][retired' >= retired]_vars
CommittedDurable == [][committedSeqs \subseteq committedSeqs']_vars
CrashRecoveryLiveness == [](crashed => <> ~crashed)
CommittedEventuallyDelivered == \A n \in 1..MaxSeq : [](n \in committedSeqs => <>(n \in deliveredSeqs))
=================================================================================
