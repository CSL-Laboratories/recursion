//! PV-04 and PV-05. Cap ids represent canonical names, node ids represent grants.
use vstd::prelude::*;
use vstd::assert_sets_equal;

verus! {

#[verifier::rlimit(30)]
pub exec fn exec_bitmask_meet(a: u64, b: u64) -> (res: u64)
    ensures res == (a & b), (res & !a) == 0, (res & !b) == 0,
{
    proof {
        assert(((a & b) & !a) == 0u64) by (bit_vector);
        assert(((a & b) & !b) == 0u64) by (bit_vector);
    }
    a & b
}

pub struct Cap {
    pub id: nat,
    pub host_reserved: bool,
}

pub struct Principal {
    pub id: nat,
    pub is_host: bool,
}

pub open spec fn meet(a: Set<Cap>, b: Set<Cap>) -> Set<Cap> {
    a.intersect(b)
}

pub open spec fn join(a: Set<Cap>, b: Set<Cap>) -> Set<Cap> {
    a.union(b)
}

pub open spec fn attenuate(c: Set<Cap>, m: Set<Cap>) -> Set<Cap> {
    meet(c, m)
}

pub open spec fn fold_attenuate(root: Set<Cap>, masks: Seq<Set<Cap>>) -> Set<Cap>
    decreases masks.len(),
{
    if masks.len() == 0 {
        root
    } else {
        attenuate(fold_attenuate(root, masks.drop_last()), masks.last())
    }
}

pub open spec fn grantable(p: Principal, c: Set<Cap>) -> Set<Cap> {
    c.filter(|x: Cap| p.is_host || !x.host_reserved)
}

// PV-04. Establish both halves of the lattice by element membership.
#[verifier::rlimit(40)]
pub proof fn lemma_lattice_laws(a: Set<Cap>, b: Set<Cap>, c: Set<Cap>)
    ensures
        meet(meet(a, b), c) =~= meet(a, meet(b, c)),
        join(join(a, b), c) =~= join(a, join(b, c)),
        meet(a, b) =~= meet(b, a),
        join(a, b) =~= join(b, a),
        meet(a, a) =~= a,
        join(a, a) =~= a,
        meet(a, join(a, b)) =~= a,
        join(a, meet(a, b)) =~= a,
{
    assert_sets_equal!(meet(meet(a, b), c), meet(a, meet(b, c)));
    assert_sets_equal!(join(join(a, b), c), join(a, join(b, c)));
    assert_sets_equal!(meet(a, b), meet(b, a));
    assert_sets_equal!(join(a, b), join(b, a));
    assert_sets_equal!(meet(a, a), a);
    assert_sets_equal!(join(a, a), a);
    assert_sets_equal!(meet(a, join(a, b)), a);
    assert_sets_equal!(join(a, meet(a, b)), a);
}

#[verifier::rlimit(40)]
pub proof fn lemma_attenuate_monotone(c: Set<Cap>, m: Set<Cap>)
    ensures
        attenuate(c, m).subset_of(c),
        attenuate(c, m).subset_of(m),
        forall|x: Cap| #[trigger] attenuate(c, m).contains(x)
            <==> c.contains(x) && m.contains(x),
{
    assert(attenuate(c, m) =~= c.intersect(m));
}

// Every mask is binding, including restrictions applied before the final hop.
#[verifier::rlimit(40)]
pub proof fn lemma_chain(root: Set<Cap>, masks: Seq<Set<Cap>>)
    ensures
        fold_attenuate(root, masks).subset_of(root),
        forall|i: int| 0 <= i < masks.len() ==>
            fold_attenuate(root, masks).subset_of(#[trigger] masks[i]),
    decreases masks.len(),
{
    if masks.len() > 0 {
        let prefix = masks.drop_last();
        let prior = fold_attenuate(root, prefix);
        let result = fold_attenuate(root, masks);
        lemma_chain(root, prefix);
        lemma_attenuate_monotone(prior, masks.last());
        assert(result.subset_of(prior));
        assert forall|i: int| 0 <= i < masks.len() implies
            result.subset_of(#[trigger] masks[i]) by {
            if i < prefix.len() {
                assert(prefix[i] == masks[i]);
                assert(prior.subset_of(prefix[i]));
            } else {
                assert(masks[i] == masks.last());
            }
        }
    }
}

#[verifier::rlimit(40)]
pub proof fn lemma_s0_nongrantable(p: Principal, c: Set<Cap>)
    ensures
        grantable(p, c).subset_of(c),
        p.is_host ==> grantable(p, c) =~= c,
        !p.is_host ==> (forall|x: Cap| x.host_reserved ==> !(#[trigger] grantable(p, c).contains(x))),
        forall|x: Cap| #[trigger] c.contains(x) && !x.host_reserved ==> grantable(p, c).contains(x),
{
    if p.is_host {
        assert_sets_equal!(grantable(p, c), c);
    }
}

// PV-05. The zero-edge path includes the grant itself. A missing edge ends a path.
pub type ParentMap = Map<nat, nat>;

pub open spec fn ancestor(parent: Map<nat, nat>, anc: nat, node: nat, steps: nat) -> bool
    decreases steps,
{
    if steps == 0 {
        anc == node
    } else {
        parent.dom().contains(node) && ancestor(parent, anc, parent[node], (steps - 1) as nat)
    }
}

pub open spec fn is_valid(parent: ParentMap, revoked: Set<nat>, node: nat, depth: nat) -> bool {
    forall|a: nat, k: nat| k <= depth && #[trigger] ancestor(parent, a, node, k)
        ==> !revoked.contains(a)
}

pub open spec fn revoke(revoked: Set<nat>, p: nat) -> Set<nat> {
    revoked.insert(p)
}

#[verifier::rlimit(30)]
pub proof fn lemma_revoke_transitive(
    parent: Map<nat, nat>, revoked: Set<nat>, p: nat, c: nat, steps: nat, depth: nat,
)
    requires
        ancestor(parent, p, c, steps),
        steps <= depth,
    ensures
        revoke(revoked, p).contains(p),
        revoked.subset_of(revoke(revoked, p)),
        !is_valid(parent, revoke(revoked, p), c, depth),
{
    let after = revoke(revoked, p);
    assert(after.contains(p));
    if is_valid(parent, after, c, depth) {
        assert(!after.contains(p));
    }
}

pub open spec fn example_tree() -> ParentMap {
    Map::empty().insert(3, 2).insert(2, 1)
}

#[verifier::rlimit(30)]
pub proof fn witness_capability_lattice()
    ensures
        ancestor(example_tree(), 1, 3, 2),
        is_valid(example_tree(), Set::empty(), 3, 2),
        !is_valid(example_tree(), revoke(Set::empty(), 1), 3, 2),
{
    let guest = Principal { id: 7, is_host: false };
    let user = Cap { id: 4, host_reserved: false };
    let host = Cap { id: 5, host_reserved: true };
    let root = set![user, host];
    let mask = set![user];
    let chain = seq![root, mask];
    lemma_lattice_laws(root, mask, set![host]);
    lemma_attenuate_monotone(root, mask);
    lemma_chain(root, chain);
    lemma_s0_nongrantable(guest, root);
    assert(root.contains(host) && !grantable(guest, root).contains(host));
    assert(grantable(guest, root).contains(user));
    reveal_with_fuel(fold_attenuate, 3);
    assert(chain.drop_last() =~= seq![root]);
    assert(fold_attenuate(root, chain).contains(user));
    assert(!fold_attenuate(root, chain).contains(host));

    let tree = example_tree();
    reveal_with_fuel(ancestor, 3);
    assert(ancestor(tree, 1, 3, 2));
    assert(is_valid(tree, Set::empty(), 3, 2));
    lemma_revoke_transitive(tree, Set::empty(), 1, 3, 2, 2);
}

} // verus!

#[test]
fn refine_pv04_lattice_and_s0() {
    use csl_ring_verus::capability_lattice::{derive, grantable, join, meet, CapSet, Principal};
    let a = CapSet::from_names(["log.write", "clock.read"]).unwrap();
    let b = CapSet::from_names(["clock.read", "file.read"]).unwrap();
    let common = meet(&a, &b);
    assert_eq!(common, meet(&b, &a));
    assert!(common <= a && common <= b);
    assert_eq!(common, CapSet::from_names(["clock.read"]).unwrap());
    assert_eq!(derive(&a, &b), common);
    let union = join(&a, &b);
    assert_eq!(union, join(&b, &a));
    assert!(a <= union && b <= union);
    assert_eq!(union.len(), 3);
    let mask = |caps: &CapSet| {
        u64::from(caps.contains("log.write"))
            | (u64::from(caps.contains("clock.read")) << 1)
            | (u64::from(caps.contains("file.read")) << 63)
    };
    assert_eq!(mask(&common), exec_bitmask_meet(mask(&a), mask(&b)));
    assert_eq!(mask(&union), mask(&a) | mask(&b));

    let host_caps = CapSet::from_names(["host", "host.exec", "hosted.read", "log.write"]).unwrap();
    assert_eq!(grantable(&Principal::Host, &host_caps), host_caps);
    for guest in [Principal::Agent(1), Principal::Plugin(2)] {
        let allowed = grantable(&guest, &host_caps);
        assert!(!allowed.contains("host") && !allowed.contains("host.exec"));
        assert_eq!(allowed, CapSet::from_names(["hosted.read", "log.write"]).unwrap());
    }
}

#[test]
fn refine_pv05_transitive_revocation() {
    use csl_ring_verus::capability_lattice::{CapSet, DelegationTree, Principal};
    let caps = CapSet::from_names(["log.write", "clock.read"]).unwrap();
    let mut tree = DelegationTree::new();
    let root = tree.grant_root(Principal::Host, &caps).unwrap();
    let child = tree.delegate(root, Principal::Agent(1), &caps).unwrap();
    let grandchild = tree.delegate(child, Principal::Plugin(2), &caps).unwrap();
    assert!(tree.invariant());
    assert!(tree.is_valid(root) && tree.is_valid(child) && tree.is_valid(grandchild));
    assert_eq!(tree.revoke(root).unwrap(), 3);
    assert!(!tree.is_valid(root) && !tree.is_valid(child) && !tree.is_valid(grandchild));
    assert!(tree.invariant());
    assert_eq!(tree.revoke(root).unwrap(), 0);
}
