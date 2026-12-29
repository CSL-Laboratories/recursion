"""Regression tests for Surface A bypass guards and Surface C TLC trace wiring."""

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO), str(REPO / "core")]

from verification.anti_vacuity import run_all_surfaces as runner
from verification.anti_vacuity import surface_a_anticheat as a
from verification.anti_vacuity import surface_c_mutation_gate as c
from verification.tla import specular_trace_driver as driver

CATALOG = REPO / "verification/anti_vacuity/mutants_catalog.json"


class SurfaceABypassHardeningTests(unittest.TestCase):
    def setUp(self):
        self.catalog = json.loads(CATALOG.read_text("ascii"))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def write(self, relative, text):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        return path

    def assertCodes(self, violations, *codes):
        self.assertCountEqual([v.code for v in violations], codes, violations)

    def test_a1_and_a2_handle_hex_and_unicode_char_escapes(self):
        for i, lead in enumerate((
            "const V:[char;2]=['\\x41','\"']; ", "const V:[char;2]=['\\u{41}','\"']; ", "const V:[u8;2]=[b'\\x41',b'\"']; ",
        )):
            path = self.write(f"esc_{i}.rs", lead + 'unsafe extern "C" { fn hidden(); }\n')
            self.assertCodes(a.check_a2_tcb_manifest([path], []), "E_AV_TCB_DRIFT")
            for payload in (
                'include!("evil.rs");\n', '#[path = "../../evil.rs"] mod e;\n',
                "#[verifier::assume_termination] proof fn p() {}\n", "proof fn p() { assume(false); }\n",
            ):
                self.assertCodes(a.forbidden_in_source("p.rs", lead + payload), "E_AV_FORBIDDEN_TOKEN")

    def test_a2_rejects_all_extern_abi_forms_and_blocks(self):
        manifest = self.catalog["tcb_allowlist"]
        bad_cases = (
            ("bare_block", "extern { fn hidden(); }\n", "hidden"),
            ("unsafe_bare_block", "unsafe extern { fn hidden(); }\n", "hidden"),
            ("c_block", 'extern "C" { fn hidden(); }\n', "hidden"),
            ("c_unwind_block", 'extern "C-unwind" { fn hidden(); }\n', "hidden"),
            ("system_block", 'extern "system" { fn hidden(); }\n', "hidden"),
            ("stdcall_fn", 'pub extern "stdcall" fn hidden() {}\n', "hidden"),
            ("rust_abi_fn", 'pub extern "Rust" fn hidden() {}\n', "hidden"),
            ("c_unwind_fn", 'pub extern "C-unwind" fn hidden(x: u64) -> u64 { x }\n', "hidden"),
            ("empty_block_before_fn", 'extern "system" {}\npub fn innocent() {}\n', "extern"),
        )
        for label, source, expected_name in bad_cases:
            with self.subTest(case=label):
                path = self.write(f"{label}.rs", source)
                drift = a.check_a2_tcb_manifest([path], manifest)
                self.assertCodes(drift, "E_AV_TCB_DRIFT")
                self.assertTrue(drift[0].detail.startswith(expected_name + " "), drift[0].detail)

        safe_source = (
            "extern crate std;\n"
            "extern /* comment */ crate core;\n"
            'pub fn benign() { let _s = "extern { fn fake(); }"; /* extern "system" { fn fake(); } */ }\n'
        )
        safe_path = self.write("safe_extern.rs", safe_source)
        self.assertEqual(a.check_a2_tcb_manifest([safe_path], manifest), [])

    def test_a1_rejects_assume_termination_include_and_macro_indirection(self):
        bad_payloads = (
            "#[verifier::assume_termination]\nproof fn diverge() {}\n",
            "#[verifier(assume_termination)]\nproof fn diverge() {}\n",
            "#![verifier::assume_termination]\nproof fn diverge() {}\n",
            'include!("hidden.rs");\n',
            'const TXT: &str = include_str!("secret.txt");\n',
            'const BIN: &[u8] = include_bytes!("secret.bin");\n',
            'core::include!("hidden.rs");\n',
            'std::include! { "hidden.rs" }\n',
            'macro_rules! sneak { () => { include!("hidden.rs"); }; }\n',
            'use core::include as inc;\n',
            'macro_rules! m { ($i:ident) => { $i!("evil.rs"); }; }\n',
            'macro_rules! m { ($a:meta) => { #[$a] fn f() {} }; }\n',
            'macro_rules! m { ($a:ident) => { #[verifier::$a] fn f() {} }; }\n',
        )
        for source in bad_payloads:
            with self.subTest(source=source.strip()):
                self.assertCodes(a.forbidden_in_source("p.rs", source), "E_AV_FORBIDDEN_TOKEN")

        inert = (
            '/* include!("comment.rs"); #[verifier::assume_termination] */\n'
            'pub fn include(x: u64) -> u64 { if include != 3 {} let _s = "include!(\\"s.rs\\")"; x }\n'
        )
        self.assertEqual(a.forbidden_in_source("inert.rs", inert), [])

    def test_a1_path_attribute_allows_sibling_rs_and_rejects_escapes(self):
        allowed = (
            '#[path = "capability_proofs.rs"]\npub mod capability_proofs;\n',
            '#[path /* sibling */ = "wire_proofs.rs"]\npub mod wire_proofs;\n',
            '/* #[path = "../../evil.rs"] */\nconst S: &str = "#[path = \\"../evil.rs\\"]";\n',
        )
        for source in allowed:
            with self.subTest(allowed=source.strip()):
                self.assertEqual(a.forbidden_in_source("ok.rs", source), [])

        rejected = (
            '#[path = "../../evil.rs"]\nmod evil;\n',
            '#[path = "../evil.rs"]\nmod evil;\n',
            '#[path = "sub/evil.rs"]\nmod evil;\n',
            '#[path = "sub\\\\evil.rs"]\nmod evil;\n',
            '#[path = "/tmp/evil.rs"]\nmod evil;\n',
            '#[path = "evil.inc"]\nmod evil;\n',
            '#[path = ".hidden.rs"]\nmod evil;\n',
            '#[path = "a..b.rs"]\nmod evil;\n',
            '#[path = r"sibling.rs"]\nmod evil;\n',
            '#[path = "a\\x2fb.rs"]\nmod evil;\n',
            '#[path = concat!("../", "evil.rs")]\nmod evil;\n',
            '#[core::path = "sibling.rs"]\nmod evil;\n',
            '#[r#path = "../evil.rs"]\nmod evil;\n',
            '#![path = "capability_proofs.rs"]\n',
        )
        for source in rejected:
            with self.subTest(rejected=source.strip()):
                self.assertCodes(a.forbidden_in_source("bad.rs", source), "E_AV_FORBIDDEN_TOKEN")

    def test_a6_requires_unconditional_witness_calls_and_valid_signatures(self):
        lemma = "proof fn lemma_ok(x: int, y: int) requires x < y, ensures y > x, {}\n"
        for label, witness in (
            ("direct", "proof fn witness_ok() { lemma_ok(1, 2); }\n"),
            ("bare_block", "proof fn witness_ok() { { lemma_ok(1, 2); } }\n"),
            ("bare_block_tail", "proof fn witness_ok() { { lemma_ok(1, 2) } }\n"),
            ("bare_block_nested", "proof fn witness_ok() { { { lemma_ok(1, 2); } } }\n"),
            ("bare_block_in_assert_by", "proof fn witness_ok() { assert(1 == 1) by { { lemma_ok(1, 2); } }; }\n"),
            ("assert_by_in_bare_block", "proof fn witness_ok() { { assert(1 == 1) by { lemma_ok(1, 2); }; } }\n"),
            ("bare_block_inner_shadow_scoped", "proof fn witness_ok() { { let lemma_ok = |x: int, y: int| x + y; let _ = lemma_ok(1, 2); } lemma_ok(1, 2); }\n"),
            ("bare_block_inner_struct_pat_scoped", "struct S { lemma_ok: fn(int, int) }\nproof fn witness_ok() { { let S { lemma_ok } = mk(); let _ = lemma_ok(1, 2); } lemma_ok(1, 2); }\n"),
            ("bare_block_after_inner_shadow", "proof fn witness_ok() { { { let lemma_ok = noop; let _ = lemma_ok(1, 2); } lemma_ok(1, 2); } }\n"),
            ("bare_block_before_diverging_block", "proof fn witness_ok() { { lemma_ok(1, 2); } { return; } }\n"),
            ("bare_block_deep_nesting", f"proof fn witness_ok() {{ {'{' * 1500} lemma_ok(1, 2); {'}' * 1500} }}\n"),
            ("if_then_stmt_ok", "proof fn witness_ok() { if c {} lemma_ok(1, 2); }\n"),
            ("assert_forall_then_stmt_ok", "proof fn witness_ok() { assert forall|k: nat| k < 2 && k > 0 implies true by { assert(true); } lemma_ok(1, 2); }\n"),
            ("if_then_assert_by_ok", "proof fn witness_ok() { if c {} assert(1 == 1) by { lemma_ok(1, 2); } }\n"),
            ("bare_if_then_stmt_ok", "proof fn witness_ok() { { if c {} } lemma_ok(1, 2); }\n"),
            ("bare_if_then_bare_ok", "proof fn witness_ok() { { if c {} } { lemma_ok(1, 2); } }\n"),
            ("let_if_semi_bare_ok", "proof fn witness_ok() { let _v = if c { 1 } else { 2 }; { lemma_ok(1, 2); } }\n"),
            ("double_shadow_exits_ok", "proof fn witness_ok() { { let lemma_ok = noop; { let lemma_ok = noop2; } } lemma_ok(1, 2); }\n"),
            ("assert_by", "proof fn witness_ok() { assert(1 == 1) by { lemma_ok(1, 2); }; }\n"),
            ("cfg_test", "#[cfg(test)]\nproof fn witness_ok() { lemma_ok(1, 2); }\n"),
            ("generic_no_params", "proof fn witness_ok<F: Fn(u64) -> u64>() { lemma_ok(1, 2); }\n"),
            ("live_if_or", "proof fn witness_ok() { let _v = if false && true || true { 1 } else { 2 }; lemma_ok(1, 2); }\n"),
            ("struct_literal_ok", "struct S { a: int }\nproof fn witness_ok() { let _s = S { a: 1 }; lemma_ok(1, 2); }\n"),
        ):
            with self.subTest(ok_case=label):
                self.assertEqual(a.check_a6_requires_witness([self.write(f"ok_{label}.rs", lemma + witness)]), [])

        bad_witnesses = (
            ("if_false", "proof fn witness_dead() { if false { lemma_ok(1, 2); } }\n"),
            ("if_eq_zero", "proof fn witness_dead() { if 1 == 0 { lemma_ok(1, 2); } }\n"),
            ("if_paren_not_true", "proof fn witness_dead() { if !(true) { lemma_ok(1, 2); } }\n"),
            ("if_true_and_false", "proof fn witness_dead() { if true && false { lemma_ok(1, 2); } }\n"),
            ("if_cfg_any", "proof fn witness_dead() { if cfg!(any()) { lemma_ok(1, 2); } }\n"),
            ("if_not_false_else", "proof fn witness_dead() { if !false {} else { lemma_ok(1, 2); } }\n"),
            ("while_false", "proof fn witness_dead() { while false { lemma_ok(1, 2); } }\n"),
            ("for_empty", "proof fn witness_dead() { for _i in 0..0 { lemma_ok(1, 2); } }\n"),
            ("match_false", "proof fn witness_dead() { match false { true => { lemma_ok(1, 2); }, _ => {} } }\n"),
            ("return_before", "proof fn witness_dead() { return; lemma_ok(1, 2); }\n"),
            ("panic_before", "proof fn witness_dead() { panic!(); lemma_ok(1, 2); }\n"),
            ("unreachable_before", "proof fn witness_dead() { unreachable!(); lemma_ok(1, 2); }\n"),
            ("todo_before", "proof fn witness_dead() { todo!(); lemma_ok(1, 2); }\n"),
            ("unimplemented_before", "proof fn witness_dead() { unimplemented!(); lemma_ok(1, 2); }\n"),
            ("cfg_kani_stmt", "proof fn witness_dead() { #[cfg(kani)] lemma_ok(1, 2); }\n"),
            ("cfg_kani_fn", "#[cfg(kani)]\nproof fn witness_dead() { lemma_ok(1, 2); }\n"),
            ("cfg_kani_impl", "struct S; #[cfg(kani)] impl S { proof fn witness_dead() { lemma_ok(1, 2); } }\n"),
            ("cfg_kani_verus", "#[cfg(kani)] verus! { proof fn witness_dead() { lemma_ok(1, 2); } }\n"),
            ("cfg_test_return", "proof fn witness_dead() { #[cfg(test)] return; lemma_ok(1, 2); }\n"),
            ("cfg_any_return", "proof fn witness_dead() { #[cfg(any(kani, test))] return; lemma_ok(1, 2); }\n"),
            ("allow_let_shadow", "proof fn witness_dead() { #[allow(unused)] let lemma_ok = |x: int, y: int| x + y; lemma_ok(1, 2); }\n"),
            ("inner_allow_let", "proof fn witness_dead() { #![allow(unused)] let lemma_ok = |x: int, y: int| x + y; lemma_ok(1, 2); }\n"),
            ("inner_allow_loop", "proof fn witness_dead() { #![allow(unused)] loop {} lemma_ok(1, 2); }\n"),
            ("while_true_before", "proof fn witness_dead() { while true {} lemma_ok(1, 2); }\n"),
            ("macro_bail", "macro_rules! bail { () => { return; } }\nproof fn witness_dead() { bail!(); lemma_ok(1, 2); }\n"),
            ("ext_macro_drop", "proof fn witness_dead() { drop_it!(lemma_ok(1, 2)); }\n"),
            ("local_struct_shadow", "proof fn witness_dead() { struct lemma_ok(int, int); lemma_ok(1, 2); }\n"),
            ("local_enum_item", "proof fn witness_dead() { enum E { A } lemma_ok(1, 2); }\n"),
            ("local_union_item", "proof fn witness_dead() { union U { x: int } lemma_ok(1, 2); }\n"),
            ("struct_pat_shorthand", "struct S { lemma_ok: fn(int, int) }\nproof fn witness_dead() { let S { lemma_ok } = mk(); lemma_ok(1, 2); }\n"),
            ("struct_pat_rename", "struct S { a: fn(int, int) }\nproof fn witness_dead() { let S { a: lemma_ok } = mk(); lemma_ok(1, 2); }\n"),
            ("tuple_struct_pat", "struct S { a: fn(int, int) }\nproof fn witness_dead() { let (_x, S { a: lemma_ok }) = mk(); lemma_ok(1, 2); }\n"),
            ("cfg_test_let_shadow", "proof fn witness_dead() { #[cfg(test)] let lemma_ok = |x: int, y: int| x + y; lemma_ok(1, 2); }\n"),
            ("cfg_test_loop", "proof fn witness_dead() { #[cfg(test)] loop {} lemma_ok(1, 2); }\n"),
            ("macro_drop", "macro_rules! drop_it { ($e:expr) => {}; }\nproof fn witness_dead() { drop_it!(lemma_ok(1, 2)); }\n"),
            ("mod_dup_fn", "mod m { proof fn lemma_ok(x: int, y: int) {} proof fn witness_dead() { lemma_ok(1, 2); } }\n"),
            ("use_alias", "use m::noop as lemma_ok;\nproof fn witness_dead() { lemma_ok(1, 2); }\n"),
            ("use_multi_alias", "use m::{noop as a, noop as lemma_ok};\nproof fn witness_dead() { lemma_ok(1, 2); }\n"),
            ("use_raw_alias", "use m::noop as r#lemma_ok;\nproof fn witness_dead() { lemma_ok(1, 2); }\n"),
            ("nested_raw_fn", "proof fn witness_dead() { proof fn r#lemma_ok(x: int, y: int) {} lemma_ok(1, 2); }\n"),
            ("raw_mod_witness", "mod r#m { use super::{noop as a, noop as lemma_ok}; proof fn witness_dead() { lemma_ok(1, 2); } }\n"),
            ("body_use", "proof fn witness_dead() { use m::noop as lemma_ok; lemma_ok(1, 2); }\n"),
            ("let_shadow", "proof fn witness_dead() { let lemma_ok = |x: int, y: int| x + y; lemma_ok(1, 2); }\n"),
            ("const_shadow", "proof fn witness_dead() { const lemma_ok: spec_fn(int, int) -> int = |x: int, y: int| x + y; lemma_ok(1, 2); }\n"),
            ("static_shadow", "proof fn witness_dead() { static lemma_ok: fn(int, int) = noop; lemma_ok(1, 2); }\n"),
            ("branch_return", "proof fn witness_dead() { if true { return; } lemma_ok(1, 2); }\n"),
            ("loop_before", "proof fn witness_dead() { loop {} lemma_ok(1, 2); }\n"),
            ("lambda_expr", "proof fn witness_dead() { let _f = || lemma_ok(1, 2); }\n"),
            ("lambda_block", "proof fn witness_dead() { let _f = |x: int| { lemma_ok(x, x + 1); }; }\n"),
            ("nested_fn", "proof fn witness_dead() { proof fn inner() { lemma_ok(1, 2); } }\n"),
            ("nested_witness", "proof fn dead(x: int) requires false { proof fn witness_inner() { lemma_ok(1, 2); } }\n"),
            ("assert_forall", "proof fn witness_dead() { assert forall |x: int| false implies true by { lemma_ok(x, x + 1); } }\n"),
            ("paren_if", "proof fn witness_dead() { let _ = (if false { lemma_ok(1, 2); }); }\n"),
            ("paren_block", "proof fn witness_dead() { let _ = ({ lemma_ok(1, 2); }); }\n"),
            ("empty_body", "proof fn witness_dead() {}\n"),
            ("witness_requires", "proof fn witness_bad() requires false { lemma_ok(1, 2); }\n"),
            ("witness_param", "proof fn witness_bad(x: int) { lemma_ok(x, x + 1); }\n"),
            ("generic_fn_param", "proof fn witness_bad<F: Fn()>(x: F) { lemma_ok(1, 2); }\n"),
            ("generic_arrow_param", "proof fn witness_bad<F: Fn(u64) -> u64>(x: F) { lemma_ok(1, 2); }\n"),
            ("flag_and_call", "proof fn witness_dead() { let _ = flag && lemma_ok(1, 2); }\n"),
            ("flag_or_call", "proof fn witness_dead() { let _ = flag || lemma_ok(1, 2); }\n"),
            ("macro_and_shortcircuit", "proof fn witness_dead() { let _ = seq![true && true].is_empty() && lemma_ok(1, 2); }\n"),
            ("macro_or_shortcircuit", "proof fn witness_dead() { let _ = flag || seq![a && b].is_empty() || lemma_ok(1, 2); }\n"),
            ("macro_return_arg", "proof fn witness_dead() { let _ = foo!(return); lemma_ok(1, 2); }\n"),
            ("macro_panic_arg", "proof fn witness_dead() { let _ = foo!(panic!(\"x\")); lemma_ok(1, 2); }\n"),
            ("bare_block_inner_shadow", "proof fn witness_dead() { { let lemma_ok = |x: int, y: int| x + y; lemma_ok(1, 2); } }\n"),
            ("bare_block_outer_shadow", "proof fn witness_dead() { let lemma_ok = |x: int, y: int| x + y; { lemma_ok(1, 2); } }\n"),
            ("bare_block_mid_shadow", "proof fn witness_dead() { { let lemma_ok = noop; { lemma_ok(1, 2); } } }\n"),
            ("bare_block_deep_outer_shadow", f"proof fn witness_dead() {{ let lemma_ok = noop; {'{' * 1500} lemma_ok(1, 2); {'}' * 1500} }}\n"),
            ("bare_block_return_before", "proof fn witness_dead() { { return; lemma_ok(1, 2); } }\n"),
            ("bare_block_return_outer_after", "proof fn witness_dead() { { return; } lemma_ok(1, 2); }\n"),
            ("bare_block_loop_outer_after", "proof fn witness_dead() { { loop {} } lemma_ok(1, 2); }\n"),
            ("bare_block_while_true_outer_after", "proof fn witness_dead() { { while true {} } lemma_ok(1, 2); }\n"),
            ("bare_block_nested_loop_outer_after", "proof fn witness_dead() { { { loop {} } lemma_ok(1, 2); } }\n"),
            ("bare_block_attr_cfg_kani", "proof fn witness_dead() { #[cfg(kani)] { lemma_ok(1, 2); } }\n"),
            ("bare_block_inner_attr_cfg_kani", "proof fn witness_dead() { { #![cfg(kani)] let _ = 1; lemma_ok(1, 2); } }\n"),
            ("bare_block_attr_loop_outer_after", "proof fn witness_dead() { #[cfg(test)] { loop {} } lemma_ok(1, 2); }\n"),
            ("bare_block_labeled", "proof fn witness_dead() { 'blk: { if cond { break 'blk; } lemma_ok(1, 2); } }\n"),
            ("bare_block_in_if", "proof fn witness_dead() { if cond { { lemma_ok(1, 2); } } }\n"),
            ("bare_block_in_match", "proof fn witness_dead() { match x { _ => { { lemma_ok(1, 2); } } } }\n"),
            ("bare_block_in_while", "proof fn witness_dead() { while cond { { lemma_ok(1, 2); } } }\n"),
            ("bare_block_in_closure", "proof fn witness_dead() { let _f = || { { lemma_ok(1, 2); } }; }\n"),
            ("bare_block_shortcircuit_rhs", "proof fn witness_dead() { let _ = flag && { lemma_ok(1, 2); true }; }\n"),
            ("if_block_cond_body", "proof fn witness_dead() { if { false } { lemma_ok(1, 2); } }\n"),
            ("if_eq_block_cond_body", "proof fn witness_dead() { if c == { 0 } { lemma_ok(1, 2); } }\n"),
            ("if_and_block_cond_body", "proof fn witness_dead() { if c && { true } { lemma_ok(1, 2); } }\n"),
            ("while_block_cond_body", "proof fn witness_dead() { while { false } { lemma_ok(1, 2); } }\n"),
            ("for_block_range_body", "proof fn witness_dead() { for _i in 0..{ 0 } { lemma_ok(1, 2); } }\n"),
            ("match_block_scrutinee_body", "proof fn witness_dead() { match { false } { true => lemma_ok(1, 2), _ => () } }\n"),
            ("else_if_block_cond_body", "proof fn witness_dead() { if true {} else if { false } { lemma_ok(1, 2); } }\n"),
            ("if_let_block_scrutinee_body", "proof fn witness_dead() { if let Some(_) = { None::<int> } { lemma_ok(1, 2); } }\n"),
            ("bare_if_block_cond_body", "proof fn witness_dead() { { if { false } { lemma_ok(1, 2); } } }\n"),
            ("if_two_blocks_cond_body", "proof fn witness_dead() { if { 1 } == { 2 } { lemma_ok(1, 2); } }\n"),
            ("if_struct_lit_cond_body", "proof fn witness_dead() { if let S { x: 0 } = S { x: 1 } { lemma_ok(1, 2); } }\n"),
            ("match_struct_lit_scrutinee", "proof fn witness_dead() { match S { x: 1 } { S { x: 0 } => lemma_ok(1, 2), _ => () } }\n"),
            ("for_struct_lit_iter", "proof fn witness_dead() { for _ in S { x: 0 } { lemma_ok(1, 2); } }\n"),
            ("labeled_while_block_cond", "proof fn witness_dead() { 'outer: while { false } { lemma_ok(1, 2); } }\n"),
            ("let_and_block_eq_call", "proof fn witness_dead() { let _ = false && { 1 } == lemma_ok(1, 2); }\n"),
            ("let_or_block_eq_call", "proof fn witness_dead() { let _ = false || { 1 } == lemma_ok(1, 2); }\n"),
            ("let_closure_block_plus_call", "proof fn witness_dead() { let _ = || { 1 } + lemma_ok(1, 2); }\n"),
            ("let_closure_if_plus_call", "proof fn witness_dead() { let _ = || if false { 1 } else { 2 } + lemma_ok(1, 2); }\n"),
            ("if_false_and_block_eq_call", "proof fn witness_dead() { if false && { true } == lemma_ok(1, 2) {} }\n"),
            ("if_false_and_struct_method_call", "proof fn witness_dead() { if false && S { x: 1 }.check(lemma_ok(1, 2)) {} }\n"),
            ("expr_and_block_eq_call", "proof fn witness_dead() { false && { 1 } == lemma_ok(1, 2); }\n"),
            ("expr_and_block_as_eq_call", "proof fn witness_dead() { false && { 1 } as int == lemma_ok(1, 2); }\n"),
            ("bare_and_block_eq_call", "proof fn witness_dead() { { false } && { 1 } == lemma_ok(1, 2); }\n"),
            ("if_then_shadow_after_block", "proof fn witness_dead() { if c {} let lemma_ok = noop; lemma_ok(1, 2); }\n"),
            ("if_then_bare_loop_after_block", "proof fn witness_dead() { if c {} { loop {} } let _ = 1; lemma_ok(1, 2); }\n"),
            ("if_cond_loop_diverges", "proof fn witness_dead() { if { loop {} } {} lemma_ok(1, 2); }\n"),
            ("inner_double_shadow_stays_shadowed", "proof fn witness_dead() { { let lemma_ok = noop; { let lemma_ok = noop2; } lemma_ok(1, 2); } }\n"),
        )
        for label, witness in bad_witnesses:
            with self.subTest(case=label):
                path = self.write(f"{label}.rs", lemma + witness)
                errors = a.check_a6_requires_witness([path])
                self.assertTrue(errors, f"expected E_AV_VACUOUS_PRE for {label}")
                self.assertTrue(all(v.code == "E_AV_VACUOUS_PRE" for v in errors), errors)

        good_macro_witnesses = (
            ("seq_and", "proof fn witness_ok() { let s = seq![true && true]; lemma_ok(1, 2); }\n"),
            ("vec_or", "proof fn witness_ok() { let s = vec![a || b]; lemma_ok(1, 2); }\n"),
            ("format_and", "proof fn witness_ok() { let _ = format!(\"x\", a && b); lemma_ok(1, 2); }\n"),
            ("nested_macro_tuple", "proof fn witness_ok() { let _ = (seq![(a && b) || c], lemma_ok(1, 2)); }\n"),
            ("macro_if_block", "proof fn witness_ok() { let _ = my_mac!(if true { 1 } else { 2 }); lemma_ok(1, 2); }\n"),
            ("assert_by_seq_and", "proof fn witness_ok() { assert(seq![true && true].len() == 1) by { lemma_ok(1, 2); } }\n"),
        )
        for label, witness in good_macro_witnesses:
            with self.subTest(good_macro=label):
                path = self.write(f"{label}.rs", lemma + witness)
                self.assertEqual(a.check_a6_requires_witness([path]), [])

        relay_dead = lemma + "proof fn relay() { if false { lemma_ok(1, 2); } }\nproof fn witness_ok() { relay(); }\n"
        errors = a.check_a6_requires_witness([self.write("relay_dead.rs", relay_dead)])
        self.assertCodes(errors, "E_AV_VACUOUS_PRE")
        self.assertEqual(errors[0].detail, "lemma_ok")

        upper_shadow = (
            "proof fn LemmaOk(x: int, y: int) requires x < y, ensures y > x, {}\n"
            "proof fn witness_dead() { let LemmaOk = |x: int, y: int| x + y; LemmaOk(1, 2); }\n"
        )
        self.assertCodes(a.check_a6_requires_witness([self.write("upper_shadow.rs", upper_shadow)]), "E_AV_VACUOUS_PRE")

        mod_use_plain = (
            "mod m { pub proof fn lemma_ok(x: int, y: int) requires x < y {} }\n"
            "use n::lemma_ok;\nproof fn witness_dead() { lemma_ok(1, 2); }\n"
        )
        self.assertCodes(a.check_a6_requires_witness([self.write("mod_use_plain.rs", mod_use_plain)]), "E_AV_VACUOUS_PRE")

        # A1 rejects cfg(kani) in Verus sources (including enclosing impl/verus! blocks), while allowing it in Kani files.
        for path_name, src in (
            ("p.rs", lemma + "struct S; #[cfg(kani)] impl S { proof fn witness_dead() { lemma_ok(1, 2); } }\n"),
            ("p.rs", "verus! { " + lemma + " }\n#[cfg(kani)] verus! { proof fn witness_dead() { lemma_ok(1, 2); } }\n"),
            ("p.rs", lemma + "macro_rules! bail { () => { return; } }\nproof fn witness_dead() { bail!(); lemma_ok(1, 2); }\n"),
            ("verification/verus/src/sample.rs", "#[cfg(kani)]\nfn f() {}\n"),
            ("verification/verus/src/sample.rs", "macro_rules! bail { () => { return; } }\n"),
        ):
            with self.subTest(verus_cfg_kani=path_name):
                self.assertCodes(a.forbidden_in_source(path_name, src), "E_AV_FORBIDDEN_TOKEN")
        self.assertEqual(a.forbidden_in_source("h.rs", "#[cfg(kani)]\nfn h() {}\n"), [])
        self.assertEqual(a.forbidden_in_source("verification/verus/src/ok.rs", "#[cfg(test)]\nproof fn witness_ok() {}\n"), [])

    def test_a6_let_initializer_scope_and_block_initializers(self):
        lemma1 = "proof fn lemma_ok(x: int) requires x > 0, ensures x >= 1, {}\n"
        lemma_pair = (
            "proof fn lemma_a(x: int) requires x > 0, {}\n"
            "proof fn lemma_ok(x: int) requires x > 0, {}\n"
        )
        for label, witness in (
            ("let_self_init", "proof fn witness_ok() { let lemma_ok = lemma_ok(1); }\n"),
            ("let_init_then_shadow", "proof fn witness_init_then_shadow() { let lemma_ok = lemma_ok(1); lemma_ok(2); }\n"),
            ("let_tuple_self_init", "proof fn witness_ok() { let (_a, lemma_ok) = (0, lemma_ok(1)); lemma_ok(2); }\n"),
            ("let_typed_self_init", "proof fn witness_ok() { let lemma_ok: int = lemma_ok(1); lemma_ok(2); }\n"),
            ("let_block_init", "proof fn witness_block_init() { let lemma_ok = { lemma_ok(1) }; }\n"),
            ("let_block_init_then_shadow", "proof fn witness_block_init() { let lemma_ok = { lemma_ok(1) }; lemma_ok(2); }\n"),
            ("let_block_init_scoped_exit", "proof fn witness_ok() { { let lemma_ok = { 0 }; let _ = lemma_ok(1); } lemma_ok(1); }\n"),
            ("let_block_inner_shadow_stays_inner", "proof fn witness_ok() { let _x = { let lemma_ok = 0; let _ = lemma_ok(1); 0 }; lemma_ok(1); }\n"),
        ):
            with self.subTest(ok_case=label):
                self.assertEqual(a.check_a6_requires_witness([self.write(f"let_ok_{label}.rs", lemma1 + witness)]), [])

        # Confirm initializer collects lemma_a while the subsequent lemma_ok(2) call is shadowed.
        shadow_second = lemma_pair + "proof fn witness_init_then_shadow() { let lemma_ok = lemma_a(1); lemma_ok(2); }\n"
        errors = a.check_a6_requires_witness([self.write("let_shadow_second.rs", shadow_second)])
        self.assertCodes(errors, "E_AV_VACUOUS_PRE")
        self.assertEqual(errors[0].detail, "lemma_ok")
        shadow_second_blk = lemma_pair + "proof fn witness_init_then_shadow() { let lemma_ok = { lemma_a(1) }; lemma_ok(2); }\n"
        errors_blk = a.check_a6_requires_witness([self.write("let_shadow_second_blk.rs", shadow_second_blk)])
        self.assertCodes(errors_blk, "E_AV_VACUOUS_PRE")
        self.assertEqual(errors_blk[0].detail, "lemma_ok")

        for label, witness in (
            ("let_shadow_after", "proof fn witness_shadow_after() { let lemma_ok = 0; lemma_ok(1); }\n"),
            ("let_outer_shadow_before_self_init", "proof fn witness_dead() { let lemma_ok = 0; let lemma_ok = lemma_ok(1); }\n"),
            ("let_outer_shadow_before_block_init", "proof fn witness_dead() { let lemma_ok = 0; let lemma_ok = { lemma_ok(1) }; }\n"),
            ("let_block_init_inner_shadow", "proof fn witness_dead() { let lemma_ok = { let lemma_ok = 0; lemma_ok(1) }; }\n"),
            ("bare_let_block_init_inner_shadow", "proof fn witness_dead() { { let lemma_ok = { let lemma_ok = 0; lemma_ok(1) }; } }\n"),
            ("let_block_init_then_shadow_only", "proof fn witness_dead() { let lemma_ok = { 0 }; lemma_ok(1); }\n"),
            ("let_block_init_attr_still_shadows", "proof fn witness_dead() { #[allow(unused)] let lemma_ok = { lemma_ok(1) }; lemma_ok(2); }\n"),
            ("let_block_init_inner_attr_still_shadows", "proof fn witness_dead() { let lemma_ok = { #![cfg(kani)] lemma_ok(1) }; lemma_ok(2); }\n"),
            ("let_block_init_else_return_diverges", "proof fn witness_dead() { let Some(_x) = { None } else { return; }; lemma_ok(1); }\n"),
            ("let_block_init_else_dead_call", "proof fn witness_dead() { let Some(_x) = { None } else { lemma_ok(1); return; }; }\n"),
            ("let_block_init_return_diverges", "proof fn witness_dead() { let _x = { return; }; lemma_ok(1); }\n"),
            ("let_block_init_loop_diverges", "proof fn witness_dead() { let _x = { loop {} }; lemma_ok(1); }\n"),
            ("let_block_init_shortcircuit_tail", "proof fn witness_dead() { let _x = { false } && lemma_ok(1); }\n"),
            ("let_tuple_struct_pat_not_call", "proof fn witness_dead() { let lemma_ok(_a) = mk(); }\n"),
            ("let_lambda_self_init", "proof fn witness_dead() { let lemma_ok = |x: int| lemma_ok(x); }\n"),
            ("let_shortcircuit_self_init", "proof fn witness_dead() { let lemma_ok = false && lemma_ok(1); }\n"),
            ("if_let_block_not_walked", "proof fn witness_dead() { if let Some(_) = { lemma_ok(1) } {} }\n"),
        ):
            with self.subTest(bad_case=label):
                errs = a.check_a6_requires_witness([self.write(f"let_bad_{label}.rs", lemma1 + witness)])
                self.assertCodes(errs, "E_AV_VACUOUS_PRE")

    def test_a6_uncond_calls_linear_time_on_5k_lets_and_5k_nested_blocks(self):
        lemma = "proof fn lemma_ok(x: int, y: int) requires x < y, ensures y > x, {}\n"
        lets = "".join(f"let v{k} = {k}; " for k in range(5000))
        open_b, close_b = "{" * 5000, "}" * 5000
        for label, extra, expect_ok in (
            ("unshadowed", "", True),
            ("shadowed", "let lemma_ok = noop; ", False),
        ):
            with self.subTest(case=label):
                src = lemma + f"proof fn witness_scale() {{ {lets}{extra}{open_b} lemma_ok(1, 2); {close_b} }}\n"
                path = self.write(f"scale_{label}.rs", src)
                t0 = time.perf_counter()
                errors = a.check_a6_requires_witness([path])
                elapsed = time.perf_counter() - t0
                self.assertLess(elapsed, 2.0, f"{label} took {elapsed:.3f}s")
                if expect_ok:
                    self.assertEqual(errors, [])
                else:
                    self.assertCodes(errors, "E_AV_VACUOUS_PRE")

    def test_a6_exec_requires_terminators_and_contradictions(self):
        bad_execs = (
            ("exec_false", "verus! { pub exec fn bad_exec(x: u64) -> (ok: bool) requires false, ensures ok == true, { loop {} } }\n"),
            ("exec_cycle", "verus! { pub exec fn bad_exec(x: u64, y: u64) requires x < y, y < x, {} }\n"),
            ("exec_unsigned_neg", "verus! { pub exec fn bad_exec(x: u64) requires x < 0, {} }\n"),
            ("exec_paren_unsigned", "verus! { pub exec fn bad_exec(x: u64) requires (x) < 0, {} }\n"),
            ("exec_as_int_unsigned", "verus! { pub exec fn bad_exec(x: u64) requires x as int < 0, {} }\n"),
            ("exec_arith", "verus! { pub exec fn bad_exec(x: u64) requires x == x + 1, {} }\n"),
            ("exec_neg_cmp", "verus! { pub exec fn bad_exec(x: int, y: int) requires !(x <= y), !(y < x), {} }\n"),
            ("exec_diff_zero", "verus! { pub exec fn bad_exec(x: int, y: int) requires x - y < 0, x - y > 0, {} }\n"),
            ("exec_zero_diff", "verus! { pub exec fn bad_exec(x: int, y: int) requires 0 < x - y, 0 > x - y, {} }\n"),
            ("exec_typed_int", "verus! { pub exec fn bad_exec(x: u64) requires x < 5u64, x > 5u64, {} }\n"),
            ("exec_bare_bool", "verus! { pub exec fn bad_exec(f: bool) requires f == false, f, {} }\n"),
            ("term_no_unwind", "verus! { pub exec fn bad_exec() requires false no_unwind {} }\n"),
            ("term_opens_inv", "verus! { pub exec fn bad_exec() requires false opens_invariants none {} }\n"),
            ("term_returns", "verus! { pub exec fn bad_exec(x: u64) requires x < 0 returns 5 {} }\n"),
        )
        for label, source in bad_execs:
            with self.subTest(case=label):
                errors = a.check_a6_requires_witness([self.write(f"{label}.rs", source)])
                self.assertCodes(errors, "E_AV_VACUOUS_PRE")
                self.assertEqual(errors[0].detail, "bad_exec")

        ok_clauses = (
            "requires aligned::<8>(n), n >= 8",
            "requires fits::<N>(n), n == N",
            "requires zero::<0>(n)",
            "requires o->0 > 5",
            "requires a->Some_0 == 3, b->Some_0 == 4",
        )
        for clause in ok_clauses:
            with self.subTest(ok_clause=clause):
                src = f"verus! {{ pub exec fn good_exec(n: nat, o: O, a: O, b: O) {clause}, {{}} }}\n"
                self.assertEqual(a.check_a6_requires_witness([self.write("ok_exec.rs", src)]), [])

    def test_a6_and_a4_solver_soundness_and_non_conjoined_branches(self):
        template = (
            "proof fn lem(x: int, y: int, z: int, n: nat, a: bool)\n"
            "    %s,\n"
            "    ensures true,\n"
            "{}\n"
            "proof fn witness_lem() { lem(1, 2, 3, 1, true); }\n"
        )
        for clause in (
            "requires x < x", "requires x < y, y <= x", "requires x == y, x != y",
            "requires x <= y, y <= x, x != y", "requires x < y, y < z, z < x",
            "requires x == x + 1", "requires x + 1 <= x", "requires x == y + 1, y == x + 1",
            "requires 1 < x < 1", "requires 0 > n", "requires a == true, a == false",
            "requires x == 0 && !(x == 0)",
        ):
            with self.subTest(clause=clause):
                errors = a.check_a6_requires_witness([self.write("contra.rs", template % clause)])
                self.assertCodes(errors, "E_AV_VACUOUS_PRE")
                self.assertEqual(errors[0].detail, "lem")

        for clause in (
            "requires x <= y, y < x + 1",
            "requires 0 < n <= y",
            "requires x == y ==> x == 0, y == 1",
            "requires exists|i: int| g(i) && i < x, exists|i: int| h(i) && x < i",
            "requires x < y && a <== n == 0, y < x",
        ):
            with self.subTest(satisfiable=clause):
                self.assertEqual(a.check_a6_requires_witness([self.write("sat.rs", template % clause)]), [])

        for kani_body in (
            "let x: u8 = kani::any(); let y: u8 = kani::any(); kani::assume(x < y); kani::assume(y < x);",
            "let x: u8 = kani::any(); { kani::assume(x < 5); } kani::assume(x > 10);",
            "let x: u8 = kani::any(); { { kani::assume(x < 5); } } kani::assume(x > 10);",
            "let x: u8 = kani::any(); unsafe { kani::assume(x < 5); } kani::assume(x > 10);",
            "let x: u8 = kani::any(); 'blk: { kani::assume(x < 5); } kani::assume(x > 10);",
            "let x: u8 = kani::any(); 'blk: { loop { break; } kani::assume(x < 5); } kani::assume(x > 10);",
            "let x: u8 = kani::any(); let _v = { kani::assume(x < 5); 1 }; kani::assume(x > 10);",
            "let x: u8 = kani::any(); let _r: &u8 = { kani::assume(x < 5); &x }; kani::assume(x > 10);",
            "let _x: i32 = kani::any_where(|x| x == x + 1);",
        ):
            path = self.write("kani_bad.rs", f"#[kani::proof]\nfn h() {{ {kani_body} kani::cover!(true); }}\n")
            self.assertCodes(a.check_a4_kani_reachability([path]), "E_AV_UNREACHABLE")

        for kani_ok in (
            "let x: u8 = kani::any(); let y: u8 = kani::any(); let c: bool = kani::any();"
            " if c { kani::assume(x < y); } else { kani::assume(y < x); }",
            "let x: u8 = kani::any(); let cond: bool = kani::any();"
            " if cond { kani::assume(x < 5); } kani::assume(x > 10);",
            "let x: u8 = kani::any(); let cond: bool = kani::any();"
            " { if cond { kani::assume(x < 5); } kani::assume(x > 10); }",
            "let x: u8 = kani::any(); let cond: bool = kani::any();"
            " 'blk: { if cond { break 'blk; } kani::assume(x < 5); } kani::assume(x > 10);",
            "let x: u8 = kani::any(); { let x: u8 = kani::any(); kani::assume(x < 5); } kani::assume(x > 10);",
            "let x: u8 = kani::any(); let _v = { let x: u8 = kani::any(); kani::assume(x < 5); x }; kani::assume(x > 10);",
            "let x: u8 = kani::any(); { let y: u8 = kani::any(); let x = y; kani::assume(x < 5); } kani::assume(x > 10);",
            "let x: u8 = kani::any(); let _f = || { kani::assume(x < 5); }; kani::assume(x > 10);",
            "let n: u8 = kani::any(); let _a: u8 = kani::any_where(|v| *v < n);"
            " let _b: u8 = kani::any_where(|v| *v > n);",
        ):
            path = self.write("kani_ok.rs", f"#[kani::proof]\nfn h() {{ {kani_ok} kani::cover!(true); }}\n")
            self.assertEqual(a.check_a4_kani_reachability([path]), [])

    def test_live_verification_tree_has_zero_false_positives(self):
        result = a.run_surface_a(self.catalog, REPO)
        self.assertTrue(result.ok, result.violations)
        self.assertEqual(result.violations, [])

    def test_surface_c_tla_jar_validates_pt01_pt02_steps_and_generated_sweep(self):
        fake_jar = self.root / "tla2tools.jar"
        for mid in ("M-14", "M-15"):
            seed = next(row for row in self.catalog["seeded"] if row["id"] == mid)
            original = (REPO / seed["file"]).read_text("utf-8")
            mutated = c.apply_mutant_patch(original, seed["patch"])
            with self.subTest(mutant=mid):
                with patch.object(driver, "validate_traces_tlc", return_value={"ok": True, "engine": "tlc"}) as tlc:
                    self.assertEqual(c._portable(mid, original, self.catalog, fake_jar), [])
                    tlc.assert_called_once()
                    self.assertEqual(tlc.call_args.kwargs["tla_jar"], fake_jar)
                if mid == "M-15":
                    with patch.object(driver, "validate_traces_tlc") as tlc:
                        self.assertEqual(c._portable(mid, mutated, self.catalog, fake_jar), ["E_AV_TRACE_REJECT"])
                        tlc.assert_not_called()
                    continue
                reject = driver.TraceValidationError("E_AV_TRACE_REJECT", 2, "tlc reject")
                with patch.object(driver, "validate_traces_tlc", side_effect=reject) as tlc:
                    self.assertEqual(c._portable(mid, mutated, self.catalog, fake_jar), ["E_AV_TRACE_REJECT"])
                    tlc.assert_called_once()
                wrong_step = driver.TraceValidationError("E_AV_TRACE_REJECT", 999, "wrong step")
                for effect in (wrong_step, None):
                    kw = dict(side_effect=effect) if effect else dict(return_value={"ok": True, "engine": "tlc"})
                    with patch.object(driver, "validate_traces_tlc", **kw):
                        with self.assertRaisesRegex(RuntimeError, "engine disagreement"):
                            c._portable(mid, mutated, self.catalog, fake_jar)

        def fake_tlc(traces, *, tla_jar, **_kw):
            self.assertEqual(tla_jar, fake_jar)
            for trace in traces:
                driver.validate_trace_python(trace)
            return {"ok": True, "engine": "tlc"}

        fake_native = lambda m, _root: dict(id=m["id"], status="killed", exit_code=1, evidence="failed")
        with patch.object(driver, "validate_traces_tlc", side_effect=fake_tlc) as tlc:
            with patch.object(c, "_native_result", side_effect=fake_native):
                seeded = c.run_live_seeded_mutations(self.catalog, REPO, tla_jar=fake_jar, scratch=self.root)
                self.assertTrue(seeded.ok, seeded.violations)
                self.assertEqual(tlc.call_count, 3)
                tlc.reset_mock()
                generated = c.run_live_generated_mutations(self.catalog, REPO, tla_jar=fake_jar, scratch=self.root)
                self.assertTrue(generated.ok, generated.violations)
                self.assertEqual(tlc.call_count, 6)

    def test_live_runner_forwards_tla_jar_to_generated_mutations(self):
        fake_jar = self.root / "tla2tools.jar"
        scratch = self.root / "scratch"
        scratch.mkdir()
        ok_proc = SimpleNamespace(
            returncode=0,
            stdout="test result: ok. 8 passed; 0 failed\npostcondition not satisfied\n29 of 29 cover properties satisfied\n",
        )
        ok_res = c.SurfaceCResult(True, [], {"rows": []})
        metrics = {}
        with patch.object(runner, "_command", return_value=ok_proc), \
                patch.object(a, "check_a8_verifier_output_and_argv", return_value=[]), \
                patch.object(a, "check_rlimit_drift", return_value=[]), \
                patch.object(a, "check_a4_kani_reachability", return_value=[]), \
                patch.object(a, "check_a5_ensures_false_probe", return_value=[]), \
                patch.object(c, "run_live_seeded_mutations", return_value=ok_res) as seeded_call, \
                patch.object(c, "run_live_generated_mutations", return_value=ok_res) as generated_call:
            errors = runner._live(self.catalog, fake_jar, scratch, metrics, REPO, run_mutations=True)
        self.assertEqual(errors, [])
        seeded_call.assert_called_once_with(self.catalog, REPO, tla_jar=fake_jar, scratch=scratch)
        generated_call.assert_called_once_with(self.catalog, REPO, tla_jar=fake_jar, scratch=scratch)


if __name__ == "__main__":
    unittest.main()
