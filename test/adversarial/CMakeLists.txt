# Adversarial (fault-injection) tests, nested under test/ but kept in their own tree: each
# turns on a test hook (backend/common/test_hooks.h) and asserts the protocol
# ABORTS: expecting() prints a message + exits nonzero, so every test is gated on its abort message
# via add_np_variant's PASS_RE. Reaching the end of a test means the injected fault went
# UNDETECTED -> nonzero exit + no abort line -> the regex fails. add_np_variant and
# _apply_strict_memaccess are the shared helpers from cmake/AgTestHelpers.cmake (included at the
# top level, so in scope here). Binaries land in bin/ like the functional tests.
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

# flip_lambda: a malicious P1 flips one broadcast AND-output Lambda (open_and_masks). Every
# honest party must abort in the c_gamma MACCheck; at nP=3 the two GARBLERS (not just the
# evaluator) catch a P1 flip.
add_np_variant(agmpc_output_cheat_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 HOOKS flip_lambda PASS_RE "cheat in c_gamma MACCheck")
add_np_variant(agmpc_output_cheat_np3 agmpc_output_cheat.cpp 3  DEFS CHEAT_NP=3 HOOKS flip_lambda PASS_RE "cheat in c_gamma MACCheck")

# flip_agg (nP>=3): the garbler-row-aggregation ring tail corrupts one aggregate row -> wrong
# Lambda_gamma -> the same MACCheck aborts.
add_np_variant(agmpc_cheat_agg_np3 agmpc_output_cheat.cpp 3 DEFS CHEAT_NP=3 HOOKS flip_agg PASS_RE "cheat in c_gamma MACCheck")

# flip_input_lambda (nP>=3): a malicious owner equivocates the input Lambda on a PURE-LINEAR
# circuit -- the c_gamma MACCheck has no AND to bind, so only the input-Lambda echo agreement
# can catch it, and every honest party must abort.
add_np_variant(agmpc_input_equiv_np3 agmpc_input_equiv.cpp 3 DEFS EQUIV_NP=3 HOOKS flip_input_lambda PASS_RE "input Lambda equivocation")

# flip_b (nP==2): a malicious GARBLER flips one transmitted designated bit b -> P1 derives a
# wrong Lambda_gamma. c_gamma is the SOLE malicious-garbler guard at nP==2, so every honest
# party must abort -- the core 2-party garbler soundness case.
add_np_variant(agmpc_cheat_b_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 HOOKS flip_b PASS_RE "cheat in c_gamma MACCheck")
# The same fault with skip_cgamma_check: the garbler answers without comparing, so only
# P1's comparison, the sole guard against a cheating garbler, can produce the abort.
add_np_variant(agmpc_cheat_b_p1check_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 HOOKS flip_b skip_cgamma_check PASS_RE "cheat in c_gamma MACCheck")

# flip_laand: corrupt the derived two-party LaAND value (deterministically) / shipped
# multiparty rows -> the preprocessing consistency check must abort (F_eq at nP==2 /
# the batched windowed-alpha RLC at nP>=3; both abort messages contain "LaAND").
add_np_variant(agmpc_cheat_laand_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 HOOKS flip_laand PASS_RE "LaAND")
add_np_variant(agmpc_cheat_laand_np3 agmpc_output_cheat.cpp 3  DEFS CHEAT_NP=3 HOOKS flip_laand PASS_RE "LaAND")

# The final retained coordinate must be checked, even in a partial row byte.
add_np_variant(agmpc_cheat_laand_high_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 HOOKS flip_laand_high PASS_RE "LaAND")
add_np_variant(agmpc_cheat_laand_high_39_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 ARGS ssp=39 HOOKS flip_laand_high PASS_RE "LaAND")
add_np_variant(agmpc_cheat_laand_high_np3 agmpc_output_cheat.cpp 3 DEFS CHEAT_NP=3 HOOKS flip_laand_high PASS_RE "LaAND")
# One lane at nP==2 runs the leaky ANDs on the single-lane row kernel; the same faults
# must abort there.
add_np_variant(agmpc_cheat_laand_lane1_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 ARGS lanes=1 HOOKS flip_laand PASS_RE "LaAND")
add_np_variant(agmpc_cheat_laand_high_lane1_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 ARGS lanes=1 HOOKS flip_laand_high PASS_RE "LaAND")
add_np_variant(agmpc_cheat_laand_high_39_lane1_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 ARGS ssp=39 lanes=1 HOOKS flip_laand_high PASS_RE "LaAND")

# At nP = 2 the bucket coin is commit-then-open, its commitments riding the half-gate rows and
# its openings the s-bits: a party that opens a seed other than the one it committed to must
# be caught.
add_np_variant(agmpc_cheat_bucket_seed_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 HOOKS flip_bucket_seed PASS_RE "bucket seed")

# flip_d / flip_xy: a malicious party flips its share of one opened bucket d-bit / Beaver x
# and sends it to everyone, keeping it itself. Every party then derives the same validly
# authenticated but wrong sigma, which the c_gamma MACCheck cannot see, so the open check
# (ashare/open_check.h) must abort. Each runs under the default checker (pairwise at nP=2,
# symmetric above) and under the other one.
add_np_variant(agmpc_cheat_d_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 HOOKS flip_d PASS_RE "open check")
add_np_variant(agmpc_cheat_d_np3 agmpc_output_cheat.cpp 3 DEFS CHEAT_NP=3 HOOKS flip_d PASS_RE "open check")
add_np_variant(agmpc_cheat_xy_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 HOOKS flip_xy PASS_RE "open check")
add_np_variant(agmpc_cheat_xy_np3 agmpc_output_cheat.cpp 3 DEFS CHEAT_NP=3 HOOKS flip_xy PASS_RE "open check")
add_np_variant(agmpc_cheat_d_symmetric_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 ARGS open_check=symmetric HOOKS flip_d PASS_RE "open check")
add_np_variant(agmpc_cheat_xy_symmetric_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 ARGS open_check=symmetric HOOKS flip_xy PASS_RE "open check")
add_np_variant(agmpc_cheat_d_pairwise_np3 agmpc_output_cheat.cpp 3 DEFS CHEAT_NP=3 ARGS open_check=pairwise HOOKS flip_d PASS_RE "open check")
add_np_variant(agmpc_cheat_xy_pairwise_np3 agmpc_output_cheat.cpp 3 DEFS CHEAT_NP=3 ARGS open_check=pairwise HOOKS flip_xy PASS_RE "open check")
# aShare consistency (check2, nP>=3): every verifier checks each party's tag on its hash
# value at the fold, and the parties agree on the hash values later, before Beaver's
# openings or a reveal: on the leaky-AND check's commitment flight, in a cut-and-choose
# batch's open check, or on their own.
# flip_bw: party 2 sends party 3 a different hash value; split_choice: party 2's bits
# differ between peers, every MAC valid; both fail party 3's tag check. two_world +
# split_choice: party 2 also sends each peer the value its bits toward that peer give, so
# every tag passes and only the agreement on the views catches it.
# agmpc_share_consistency.cpp has no AND, so its agreement is the settle before the
# reveal; with the and argument it has one, and split_draw=0 splits only the input
# draw, so the triples stay consistent and the AND-gate call compares the views on its
# leaky-AND check's commitment flight, before Beaver's x. split_delta (check1): party 2's
# global key toward party 3 differs from the one toward everyone else; check1, on the
# session's first draw, must abort. adapt_check1 with it: party 2 also answers check1 as if
# every party's tail bits were one value toward all its peers, reading them off check1's
# opened y's; the tail's bits of their own per peer must still make check1 abort.
add_np_variant(agmpc_cheat_bw_np3 agmpc_output_cheat.cpp 3 DEFS CHEAT_NP=3 HOOKS flip_bw PASS_RE "cheat aShare")
add_np_variant(agmpc_cheat_bw_pairwise_np3 agmpc_output_cheat.cpp 3 DEFS CHEAT_NP=3 ARGS open_check=pairwise HOOKS flip_bw PASS_RE "cheat aShare")
add_np_variant(agmpc_share_split_choice_np3 agmpc_share_consistency.cpp 3 DEFS CONSISTENCY_NP=3 HOOKS split_choice PASS_RE "cheat aShare")
add_np_variant(agmpc_share_flip_bw_np3 agmpc_share_consistency.cpp 3 DEFS CONSISTENCY_NP=3 HOOKS flip_bw PASS_RE "cheat aShare")
add_np_variant(agmpc_share_two_world_np3 agmpc_share_consistency.cpp 3 DEFS CONSISTENCY_NP=3 HOOKS split_choice two_world PASS_RE "cheat aShare: parties saw different consistency values")
add_np_variant(agmpc_share_two_world_np4 agmpc_share_consistency.cpp 4 DEFS CONSISTENCY_NP=4 HOOKS split_choice two_world PASS_RE "cheat aShare: parties saw different consistency values")
add_np_variant(agmpc_share_two_world_and_np3 agmpc_share_consistency.cpp 3 DEFS CONSISTENCY_NP=3 ARGS and HOOKS split_choice split_draw=0 two_world PASS_RE "cheat aShare: parties saw different consistency values")
add_np_variant(agmpc_share_two_world_and_np4 agmpc_share_consistency.cpp 4 DEFS CONSISTENCY_NP=4 ARGS and HOOKS split_choice split_draw=0 two_world PASS_RE "cheat aShare: parties saw different consistency values")
# bank: a call served from the cut-and-choose bank compares the views before x and y.
# split_draw=4 is the third input's draw, after the two inputs, the first AND gates' masks
# and the bank's candidates. The symmetric checker (the default here) would otherwise
# compare them only in its zero test, after x and y, with a different abort.
add_np_variant(agmpc_share_two_world_bank_np3 agmpc_share_consistency.cpp 3 DEFS CONSISTENCY_NP=3 ARGS bank cnc=1024 HOOKS split_choice split_draw=4 two_world PASS_RE "cheat aShare: parties saw different consistency values")
add_np_variant(agmpc_share_two_world_bank_np4 agmpc_share_consistency.cpp 4 DEFS CONSISTENCY_NP=4 ARGS bank cnc=1024 HOOKS split_choice split_draw=4 two_world PASS_RE "cheat aShare: parties saw different consistency values")
add_np_variant(agmpc_share_split_delta_np3 agmpc_share_consistency.cpp 3 DEFS CONSISTENCY_NP=3 HOOKS split_delta PASS_RE "cheat check1")
add_np_variant(agmpc_share_split_delta_np4 agmpc_share_consistency.cpp 4 DEFS CONSISTENCY_NP=4 HOOKS split_delta PASS_RE "cheat check1")
add_np_variant(agmpc_share_adapt_check1_np3 agmpc_share_consistency.cpp 3 DEFS CONSISTENCY_NP=3 HOOKS split_delta adapt_check1 PASS_RE "cheat check1")
add_np_variant(agmpc_share_adapt_check1_np4 agmpc_share_consistency.cpp 4 DEFS CONSISTENCY_NP=4 HOOKS split_delta adapt_check1 PASS_RE "cheat check1")
# tamper_prefix: party 1, the primary COT receiver toward party 2, flips one bit of the
# first correction of the 128-COT bootstrap prefix on the wire. Party 2 must abort in its
# check of that prefix, before the reverse direction's base OTs are derived from it. Without
# that check, party 1's own reverse PPRF check fails first and party 2 never checks, so the
# regex distinguishes the two. Only SoftSpokenMint derives a reverse direction from a prefix.
if(EMP_AG_OT_BACKEND STREQUAL "SoftSpoken")
  add_np_variant(agmpc_cheat_prefix_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 HOOKS tamper_prefix PASS_RE "SoftSpoken subspace VOLE check failed")
  add_np_variant(agmpc_cheat_prefix_np3 agmpc_output_cheat.cpp 3 DEFS CHEAT_NP=3 HOOKS tamper_prefix PASS_RE "SoftSpoken subspace VOLE check failed")
endif()

# flip_agg_mid (nP>=4): a MIDDLE aggregation-ring node (not head/tail) corrupts a row -> the tail
# forwards it -> the c_gamma MACCheck aborts. Complements the tail-only flip_agg and is the
# suite's only nP=4 adversarial case.
add_np_variant(agmpc_cheat_agg_mid_np4 agmpc_output_cheat.cpp 4 DEFS CHEAT_NP=4 HOOKS flip_agg_mid PASS_RE "cheat in c_gamma MACCheck")
# flip_direct (nP>=3, direct delivery): the last garbler corrupts a row it sends P1 directly ->
# wrong Lambda_gamma -> the c_gamma MACCheck aborts, in streaming and prepared runs.
add_np_variant(agmpc_cheat_direct_np3 agmpc_output_cheat.cpp 3
               DEFS CHEAT_NP=3 ARGS delivery=direct HOOKS flip_direct PASS_RE "cheat in c_gamma MACCheck")
add_np_variant(agmpc_cheat_direct_np4 agmpc_output_cheat.cpp 4
               DEFS CHEAT_NP=4 ARGS delivery=direct HOOKS flip_direct PASS_RE "cheat in c_gamma MACCheck")
# Auth::WRK, where P1 checks every gate itself. flip_p1_row: a garbler (the last, or party 2
# with flip_party=2) flips a bit of its unconditional row toward P1, so P1's check
# of that gate fails. flip_g (nP=2), flip_agg / flip_agg_mid (ring) and flip_direct corrupt
# half-gate or cross rows instead: P1 recovers a wrong label, which fails the garbler's check
# of the output masks P1 hands it or, with the depth2 argument, P1's own check of the next gate.
# flip_delivered_lambda: P1 hands garbler 2 a flipped output mask.
add_np_variant(agmpc_cheat_wrk_p1row_np2 agmpc_output_cheat.cpp 2
               DEFS CHEAT_NP=2 ARGS auth=wrk HOOKS flip_p1_row PASS_RE "WRK: a garbled gate failed")
add_np_variant(agmpc_cheat_wrk_p1row_np3 agmpc_output_cheat.cpp 3
               DEFS CHEAT_NP=3 ARGS auth=wrk HOOKS flip_p1_row PASS_RE "WRK: a garbled gate failed")
add_np_variant(agmpc_cheat_wrk_p1row_direct_np3 agmpc_output_cheat.cpp 3
               DEFS CHEAT_NP=3 ARGS auth=wrk delivery=direct HOOKS flip_p1_row
               PASS_RE "WRK: a garbled gate failed")
add_np_variant(agmpc_cheat_wrk_p1row_party2_np3 agmpc_output_cheat.cpp 3
               DEFS CHEAT_NP=3 ARGS auth=wrk HOOKS flip_p1_row flip_party=2
               PASS_RE "WRK: a garbled gate failed")
add_np_variant(agmpc_cheat_wrk_p1row_party2_direct_np3 agmpc_output_cheat.cpp 3
               DEFS CHEAT_NP=3 ARGS auth=wrk delivery=direct HOOKS flip_p1_row flip_party=2
 PASS_RE "WRK: a garbled gate failed")
add_np_variant(agmpc_cheat_wrk_g_np2 agmpc_output_cheat.cpp 2
               DEFS CHEAT_NP=2 ARGS auth=wrk HOOKS flip_g PASS_RE "WRK: P1's output masks")
add_np_variant(agmpc_cheat_wrk_g_depth2_np2 agmpc_output_cheat.cpp 2
               DEFS CHEAT_NP=2 ARGS auth=wrk depth2 HOOKS flip_g
               PASS_RE "WRK: a garbled gate failed")
add_np_variant(agmpc_cheat_wrk_agg_np3 agmpc_output_cheat.cpp 3
               DEFS CHEAT_NP=3 ARGS auth=wrk HOOKS flip_agg PASS_RE "WRK: P1's output masks")
add_np_variant(agmpc_cheat_wrk_agg_depth2_np3 agmpc_output_cheat.cpp 3
               DEFS CHEAT_NP=3 ARGS auth=wrk depth2 HOOKS flip_agg
               PASS_RE "WRK: a garbled gate failed")
add_np_variant(agmpc_cheat_wrk_agg_mid_np4 agmpc_output_cheat.cpp 4
               DEFS CHEAT_NP=4 ARGS auth=wrk HOOKS flip_agg_mid PASS_RE "WRK: P1's output masks")
add_np_variant(agmpc_cheat_wrk_direct_np3 agmpc_output_cheat.cpp 3
               DEFS CHEAT_NP=3 ARGS auth=wrk delivery=direct HOOKS flip_direct
               PASS_RE "WRK: P1's output masks")
add_np_variant(agmpc_cheat_wrk_lambda_np2 agmpc_output_cheat.cpp 2
               DEFS CHEAT_NP=2 ARGS auth=wrk HOOKS flip_delivered_lambda
               PASS_RE "WRK: P1's output masks")
add_np_variant(agmpc_cheat_wrk_lambda_np3 agmpc_output_cheat.cpp 3
               DEFS CHEAT_NP=3 ARGS auth=wrk HOOKS flip_delivered_lambda
               PASS_RE "WRK: P1's output masks")
add_np_variant(agmpc_prepared_cheat_wrk_p1row_np3 agmpc_prepared_cheat.cpp 3
               DEFS CHEAT_NP=3 ARGS auth=wrk HOOKS flip_p1_row PASS_RE "WRK: a garbled gate failed")

# The same integrity boundaries after an offline/online split: the row fault is
# delivered and stored during prepare(), then detected only after online binding;
# the zero-AND input split is still caught by the shared Lambda echo.
add_np_variant(agmpc_prepared_cheat_b_np2 agmpc_prepared_cheat.cpp 2 DEFS CHEAT_NP=2 HOOKS flip_b PASS_RE "cheat in c_gamma MACCheck")
add_np_variant(agmpc_prepared_cheat_b_p1check_np2 agmpc_prepared_cheat.cpp 2 DEFS CHEAT_NP=2 HOOKS flip_b skip_cgamma_check PASS_RE "cheat in c_gamma MACCheck")
add_np_variant(agmpc_prepared_cheat_agg_np3 agmpc_prepared_cheat.cpp 3 DEFS CHEAT_NP=3 HOOKS flip_agg PASS_RE "cheat in c_gamma MACCheck")
add_np_variant(agmpc_prepared_cheat_direct_np3 agmpc_prepared_cheat.cpp 3
               DEFS CHEAT_NP=3 ARGS delivery=direct HOOKS flip_direct PASS_RE "cheat in c_gamma MACCheck")
add_np_variant(agmpc_prepared_input_equiv_np3 agmpc_prepared_cheat.cpp 3 DEFS CHEAT_NP=3 HOOKS flip_input_lambda PASS_RE "input Lambda equivocation")

# A caller-provided adopted bundle must be authenticated under this session's
# Delta. Corrupt a non-value MAC bit after ordinary authentication and require
# the prepared soldering open to reject it before evaluation.
add_np_variant(agmpc_prepared_adopt_mac_np2 agmpc_prepared_cheat.cpp 2 DEFS CHEAT_NP=2 HOOKS corrupt_adopted_share PASS_RE "open_to_targets: share-MAC hash mismatch")
# A staged input passed twice is one input: its owner broadcasts it once, and the repeat takes
# the first wire's value through an opened difference of masks. flip_repeat: party 1 corrupts
# its MAC on that difference, which the opening's MAC check must reject.
add_np_variant(agmpc_prepared_repeat_mac_np2 agmpc_prepared_cheat.cpp 2 DEFS CHEAT_NP=2 HOOKS flip_repeat PASS_RE "open_to_targets: share-MAC hash mismatch")
add_np_variant(agmpc_prepared_repeat_mac_np3 agmpc_prepared_cheat.cpp 3 DEFS CHEAT_NP=3 HOOKS flip_repeat PASS_RE "open_to_targets: share-MAC hash mismatch")
# split_repeat: the owner offers a second value for the repeat, which the run must ignore,
# so the circuit x ^ y still computes 0.
add_np_variant(agmpc_prepared_split_repeat_np2 agmpc_prepared_cheat.cpp 2 DEFS CHEAT_NP=2 HOOKS split_repeat PASS_RE "the repeat took its first wire's value")
add_np_variant(agmpc_prepared_split_repeat_np3 agmpc_prepared_cheat.cpp 3 DEFS CHEAT_NP=3 HOOKS split_repeat PASS_RE "the repeat took its first wire's value")

# The paired prepare-only runs prove row corruption is stored without aborting
# during the offline phase; the variants above then require its online MACCheck
# abort. Keeping this as a separate successful run avoids a fragile cross-process
# output-order regex.
add_np_variant(agmpc_prepared_cheat_b_np2_offline agmpc_prepared_cheat.cpp 2 DEFS CHEAT_NP=2
               HOOKS flip_b ARGS prepare-only)
add_np_variant(agmpc_prepared_cheat_agg_np3_offline agmpc_prepared_cheat.cpp 3 DEFS CHEAT_NP=3
               HOOKS flip_agg ARGS prepare-only)

# Cut-and-choose triples (the cnc argument, backend/triple/cut_and_choose_triples.h).
# cnc_flip_product: party 2 flips every product correction it sends party 1, so about half the
# candidates are wrong. cnc_flip_zr: party 2 opens a wrong z ^ r for one candidate to everyone.
# cnc_flip_open: party 2 opens a wrong share of one sacrifice difference to everyone. The open
# check (sacrifice residuals, opened values) or the cut must abort. cnc_split_zr (nP >= 3): party
# 2 sends party 3 a different opening of z ^ r than everyone else, so parties 1 and 3 correct
# the candidates differently, which the aShare check's tags catch at the cut-and-choose
# coin, before the agreement on the views runs. cnc_king_split (nP >= 3, kings): as a king, party 2 sends party 3 a different opened
# value, which leaves party 3 a residual the symmetric check catches.
set(_cnc cnc=1024)
add_np_variant(agmpc_cheat_cnc_product_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 ARGS ${_cnc} HOOKS cnc_flip_product PASS_RE "cut-and-choose")
add_np_variant(agmpc_cheat_cnc_product_np3 agmpc_output_cheat.cpp 3 DEFS CHEAT_NP=3 ARGS ${_cnc} HOOKS cnc_flip_product PASS_RE "cut-and-choose")
add_np_variant(agmpc_cheat_cnc_zr_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 ARGS ${_cnc} HOOKS cnc_flip_zr PASS_RE "cut-and-choose")
add_np_variant(agmpc_cheat_cnc_zr_np3 agmpc_output_cheat.cpp 3 DEFS CHEAT_NP=3 ARGS ${_cnc} HOOKS cnc_flip_zr PASS_RE "cut-and-choose")
add_np_variant(agmpc_cheat_cnc_open_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 ARGS ${_cnc} HOOKS cnc_flip_open PASS_RE "cut-and-choose")
add_np_variant(agmpc_cheat_cnc_open_np3 agmpc_output_cheat.cpp 3 DEFS CHEAT_NP=3 ARGS ${_cnc} HOOKS cnc_flip_open PASS_RE "cut-and-choose")
add_np_variant(agmpc_cheat_cnc_split_zr_np3 agmpc_output_cheat.cpp 3 DEFS CHEAT_NP=3 ARGS ${_cnc} HOOKS cnc_split_zr PASS_RE "cheat aShare: MAC tag mismatch")
add_np_variant(agmpc_cheat_cnc_split_zr_pairwise_np3 agmpc_output_cheat.cpp 3 DEFS CHEAT_NP=3 ARGS ${_cnc} open_check=pairwise HOOKS cnc_split_zr PASS_RE "cheat aShare: MAC tag mismatch")
add_np_variant(agmpc_cheat_cnc_king_split_np3 agmpc_output_cheat.cpp 3 DEFS CHEAT_NP=3 ARGS ${_cnc} HOOKS cnc_king_split PASS_RE "cut-and-choose: opened values")
add_np_variant(agmpc_cheat_cnc_king_split_np4 agmpc_output_cheat.cpp 4 DEFS CHEAT_NP=4 ARGS ${_cnc} HOOKS cnc_king_split PASS_RE "cut-and-choose: opened values")
# cnc_flip_all_zr: party 2 opens every candidate's z ^ r wrong, so every candidate is wrong in
# the same way, which every sacrifice passes: only the cut can abort, and always does.
# cnc_flip_receiver: as party 1's receiver, party 2 combines every correction under the wrong
# choice bit, an error it knows (the binding the hashed correlation gives). The forced
# checkers: cnc_flip_open and cnc_flip_product under the other checker; cnc_flip_residual (pairwise,
# nP > 2): party 2 sends everyone a wrong share of a sacrifice residual, caught by its MAC.
add_np_variant(agmpc_cheat_cnc_all_zr_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 ARGS ${_cnc} HOOKS cnc_flip_all_zr PASS_RE "a cut triple is incorrect")
add_np_variant(agmpc_cheat_cnc_all_zr_np3 agmpc_output_cheat.cpp 3 DEFS CHEAT_NP=3 ARGS ${_cnc} HOOKS cnc_flip_all_zr PASS_RE "a cut triple is incorrect")
add_np_variant(agmpc_cheat_cnc_receiver_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 ARGS ${_cnc} HOOKS cnc_flip_receiver PASS_RE "cut-and-choose")
add_np_variant(agmpc_cheat_cnc_receiver_np3 agmpc_output_cheat.cpp 3 DEFS CHEAT_NP=3 ARGS ${_cnc} HOOKS cnc_flip_receiver PASS_RE "cut-and-choose")
add_np_variant(agmpc_cheat_cnc_open_symmetric_np2 agmpc_output_cheat.cpp 2 DEFS CHEAT_NP=2 ARGS ${_cnc} open_check=symmetric HOOKS cnc_flip_open PASS_RE "cut-and-choose: opened values")
add_np_variant(agmpc_cheat_cnc_open_pairwise_np3 agmpc_output_cheat.cpp 3 DEFS CHEAT_NP=3 ARGS ${_cnc} open_check=pairwise HOOKS cnc_flip_open PASS_RE "cut-and-choose: MAC tag mismatch")
add_np_variant(agmpc_cheat_cnc_product_pairwise_np3 agmpc_output_cheat.cpp 3 DEFS CHEAT_NP=3 ARGS ${_cnc} open_check=pairwise HOOKS cnc_flip_product PASS_RE "cut-and-choose")
add_np_variant(agmpc_cheat_cnc_residual_pairwise_np3 agmpc_output_cheat.cpp 3 DEFS CHEAT_NP=3 ARGS ${_cnc} open_check=pairwise HOOKS cnc_flip_residual PASS_RE "cut-and-choose: MAC tag mismatch")
# A call served from the bank draws no COTs of its own, so it runs the COT check behind the
# walk's masks itself, before Beaver's x and the garbled rows (agmpc_bank_hit_cheat.cpp).
# tamper_draw=4 names the draw of the bank-hit chain's output masks, the session's fifth after
# the two inputs, the first AND gate's mask and the bank's candidates: party 1 complements its
# first correction to party 2 there, and party 2 must abort in that check, after the first
# reveal filled the bank. Only SoftSpokenMint sends corrections on the wire.
if(EMP_AG_OT_BACKEND STREQUAL "SoftSpoken")
  add_np_variant(agmpc_cheat_bank_hit_np2 agmpc_bank_hit_cheat.cpp 2 DEFS CHEAT_NP=2 ARGS cnc=20480
                 HOOKS tamper_draw=4 PASS_RE "bank filled.*SoftSpoken subspace VOLE check failed")
  add_np_variant(agmpc_cheat_bank_hit_np3 agmpc_bank_hit_cheat.cpp 3 DEFS CHEAT_NP=3 ARGS cnc=20480
                 HOOKS tamper_draw=4 PASS_RE "bank filled.*SoftSpoken subspace VOLE check failed")
  # Share mode: tamper_draw=2 is the second share_random draw, after the first draw and
  # the bank's candidates.
  add_np_variant(agmpc_cheat_bank_hit_share_np2 agmpc_bank_hit_cheat.cpp 2 DEFS CHEAT_NP=2
                 ARGS cnc=20480 share HOOKS tamper_draw=2
                 PASS_RE "bank filled.*SoftSpoken subspace VOLE check failed")
  # The garbling only asserts what the AND-gate protocol checks. skip_bank_cot_check: a
  # call served from the bank leaves out its COT check, so the garbling's assertion after
  # the call must abort. (SilentFerret's streams are checked when prepaid: nothing to skip.)
  add_np_variant(agmpc_bank_skip_cot_check_np2 agmpc_bank_hit_cheat.cpp 2 DEFS CHEAT_NP=2
                 ARGS cnc=20480 HOOKS skip_bank_cot_check
                 PASS_RE "bank filled.*drew COTs after its last COT check")
endif()
# skip_bank_settle: a call served from the bank leaves out its comparison of views at
# nP > 2, so Beaver's assertion must abort.
add_np_variant(agmpc_bank_skip_settle_np3 agmpc_share_consistency.cpp 3 DEFS CONSISTENCY_NP=3
               ARGS bank cnc=1024 HOOKS skip_bank_settle
               PASS_RE "Beaver: x left before the parties compared their share-consistency views")

# Circuit mode (Computation, ../agmpc_computation.cpp). flip_output_share: the last party
# flips its share of the first output position, keeping its MACs; the recipient's MAC check
# aborts, under KRRW after the output check and under WRK before evaluation.
# flip_delivered_lambda: P1 hands garbler 2 a flipped masked value; garbler 2's label check
# aborts. flip_input_lambda: an owner equivocates a masked input; the echo aborts.
foreach(_np 2 3)
    add_np_variant(agmpc_computation_flip_share_np${_np} ../agmpc_computation.cpp ${_np}
                   DEFS COMP_NP=${_np} HOOKS flip_output_share PASS_RE "share-MAC hash mismatch")
    add_np_variant(agmpc_computation_flip_share_wrk_np${_np} ../agmpc_computation.cpp ${_np}
                   DEFS COMP_NP=${_np} ARGS auth=wrk HOOKS flip_output_share
                   PASS_RE "share-MAC hash mismatch")
    add_np_variant(agmpc_computation_flip_handoff_np${_np} ../agmpc_computation.cpp ${_np}
                   DEFS COMP_NP=${_np} ARGS auth=wrk HOOKS flip_delivered_lambda
                   PASS_RE "WRK: P1's output masks do not match its labels")
endforeach()
add_np_variant(agmpc_computation_equiv_np3 ../agmpc_computation.cpp 3
               DEFS COMP_NP=3 HOOKS flip_input_lambda PASS_RE "input Lambda equivocation")
add_np_variant(agmpc_computation_equiv_wrk_np3 ../agmpc_computation.cpp 3
               DEFS COMP_NP=3 ARGS auth=wrk HOOKS flip_input_lambda
               PASS_RE "input Lambda equivocation")

# Share mode (../agmpc_share_eval.cpp). flip_xy: party 2 flips its share of a layer's first
# x and sends it to everyone; flip_tag: party 2 flips the last byte of the tag it sends to
# P1, at the full and the 80-bit width. The pairwise check must abort.
foreach(_np 2 3)
    add_np_variant(agmpc_share_eval_flip_xy_np${_np} ../agmpc_share_eval.cpp ${_np}
                   DEFS SHARE_NP=${_np} HOOKS flip_xy PASS_RE "share evaluation: MAC tag mismatch")
endforeach()
add_np_variant(agmpc_share_eval_flip_tag_np3 ../agmpc_share_eval.cpp 3
               DEFS SHARE_NP=3 HOOKS flip_tag PASS_RE "share evaluation: MAC tag mismatch")
add_np_variant(agmpc_share_eval_flip_tag80_np3 ../agmpc_share_eval.cpp 3
               DEFS SHARE_NP=3 ARGS tag_bytes=10 HOOKS flip_tag
               PASS_RE "share evaluation: MAC tag mismatch")

# The output masks opened ahead of the run (../agmpc_computation_bound.cpp, expert_open_output_masks):
# the last party flips its share of the first output, a Public one, so every honest party aborts
# in that call, before the run.
foreach(_np 2 3)
    add_np_variant(agmpc_computation_bound_expert_flip_np${_np} ../agmpc_computation_bound.cpp ${_np}
                   DEFS BOUND_NP=${_np} ARGS auth=wrk expert expert_only HOOKS flip_output_share
                   PASS_RE "share-MAC hash mismatch")
    set_tests_properties(agmpc_computation_bound_expert_flip_np${_np}
                         PROPERTIES FAIL_REGULAR_EXPRESSION "P1 reached the run")
endforeach()
