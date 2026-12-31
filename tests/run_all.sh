#!/bin/bash
# every python test, from the release folder: bash tests/run_all.sh [python] [K/N]
# K/N runs part K of N; the parts together are the whole list. LIST_ONLY=1 prints the names and runs nothing.
# VORWATCH_TEST_JOBS=N (or auto: one per CPU) runs N files at a time; files that time themselves or take a port run
# one at a time afterwards. Unset or 1: one at a time, in list order.
cd "$(dirname "$0")/.." || exit 1
PY="${1:-python3}"; fail=0; part=1; parts=1; n=0; together=(); alone=()
if [ -n "${2:-}" ]; then
  [[ "$2" =~ ^([1-9][0-9]?)/([1-9][0-9]?)$ ]] || { echo "use: run_all.sh [python] [K/N]" >&2; exit 2; }
  part=${BASH_REMATCH[1]}; parts=${BASH_REMATCH[2]}
  [ "$part" -le "$parts" ] || { echo "part $part of $parts does not exist" >&2; exit 2; }
fi
jobs="${VORWATCH_TEST_JOBS:-1}"
[ "$jobs" != auto ] || jobs=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)
[[ "$jobs" =~ ^[1-9][0-9]{0,2}$ ]] || { echo "use: VORWATCH_TEST_JOBS=N or auto" >&2; exit 2; }
# no test may call out: anything that tries meets a closed port, on this machine only
export http_proxy=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9
export no_proxy=localhost,127.0.0.1,::1 NO_PROXY=localhost,127.0.0.1,::1
# tests make their own repositories: a pull request job's base branch must not be applied to them
unset GITHUB_BASE_REF CI_COMMIT_BRANCH CI_MERGE_REQUEST_DIFF_BASE_SHA CI_MERGE_REQUEST_TARGET_BRANCH_SHA CI_MERGE_REQUEST_TARGET_BRANCH_NAME
unset GITHUB_EVENT_NAME GITHUB_EVENT_PATH GITHUB_REF_NAME GITHUB_REF_TYPE VORWATCH_BASE_BRANCH
# a checkout made on Windows holds no executable bits; npm and install.sh set them on a real install
chmod +x bin/* install.sh tests/fake_cli.py 2>/dev/null
# tests that make files and check their modes expect the usual 022; an account with 002 (Ubuntu useradd) would differ
umask 022
for t in tests/test_r40_qa_01.py tests/test_r40_qa_02.py tests/test_r40_qa_03.py tests/test_r40_qa_04.py tests/test_r40_qa_05.py tests/test_r40_qa_06.py tests/test_r40_qb_01.py tests/test_r40_qb_02.py tests/test_r40_qb_03.py tests/test_r40_qb_04.py tests/test_r40_qb_05.py tests/test_r40_qb_06.py tests/test_r40_qc_01.py tests/test_r40_qc_02.py tests/test_r40_qc_03.py tests/test_r40_qc_04.py tests/test_r40_qd_01.py tests/test_r40_qd_02.py tests/test_r40_qe_01.py tests/test_r40_qe_02.py tests/test_r40_qe_03.py test_appscan.py test_coderules.py parity/test_parity.py parity/test_cloud.py tests/test_next.py tests/test_domain.py tests/test_dns_no_tcp.py tests/test_capped_note.py tests/test_gaps.py tests/test_gaps_merge.py \
         tests/test_dtrack.py tests/test_jobs.py tests/test_exposed.py tests/test_backup.py tests/test_code.py tests/test_medium.py tests/test_image.py tests/test_taint.py tests/test_dataclass.py tests/test_devflow.py tests/test_review.py tests/test_mcp.py tests/test_quantum.py tests/test_security.py tests/test_javaflow.py tests/test_webflow.py tests/test_jsflow.py tests/test_jsspecs.py tests/test_depth.py tests/test_qa017.py tests/test_schedule.py tests/test_output.py tests/test_iacrules.py tests/test_k8sdepth.py tests/test_userrules.py tests/test_markup.py tests/test_maven.py tests/test_manifests.py tests/test_falsealarm.py tests/test_false_alarms.py tests/test_falsealarms.py tests/test_exposure_bench.py tests/test_triage_noise.py tests/test_hostchecks.py tests/test_cloudapi.py tests/test_oci.py tests/test_artifacts.py tests/test_secrets2.py tests/test_incremental.py tests/test_prcomment.py tests/test_stdio.py tests/test_aiscan.py tests/test_limits.py tests/test_wiring.py tests/test_pull_sig.py tests/test_iacgaps.py integrations/tests/test_integrations.py tests/test_keycheck.py tests/test_annotate_active.py tests/test_engines.py tests/test_tracee.py tests/test_cvehistory.py tests/test_langgap.py tests/test_trivy_pains.py tests/test_trivygap.py tests/test_swiss.py tests/test_malware.py tests/test_watchmore.py tests/test_policy.py tests/test_newuser.py tests/test_open_parity.py tests/test_checks.py tests/test_bugsweep.py tests/test_langrules.py tests/test_notify_more.py tests/test_notify_push.py tests/test_ci_hosts.py tests/test_ticketpath.py tests/test_easy.py tests/test_patterns.py tests/test_cloudrules.py tests/test_behave.py tests/test_xfile.py tests/test_typeflow.py tests/test_redos.py tests/test_deepsecrets.py tests/test_packedsecrets.py tests/test_reach.py tests/test_reach_fn.py tests/test_callgraph.py tests/test_callgraph_more.py tests/test_osvdb.py tests/test_yaml.py tests/test_fixplan.py tests/test_cli_offline.py tests/test_purge.py tests/test_purge_copy.py tests/test_retest.py tests/test_hang.py tests/test_regress2.py tests/test_libgap.py tests/test_sweep.py tests/test_honest.py tests/test_round2.py tests/test_fpfix.py tests/test_leaks.py tests/test_ticketclose.py tests/test_send.py tests/test_morelocks.py tests/test_openvex.py tests/test_annotations.py tests/test_userflow.py tests/test_userflow_langs.py tests/test_starter_rules.py tests/test_ktflow.py tests/test_blockflow.py tests/test_cpan.py tests/test_helmrender.py tests/test_fuzzfix.py tests/test_opsfix.py tests/test_cheapup.py tests/test_redteam.py tests/test_redact.py tests/test_mask2.py tests/test_mask3.py tests/test_bare.py tests/test_server2.py tests/test_deepen_online.py tests/test_deepen_real.py tests/test_web_real.py tests/test_fleetpull.py tests/test_hostaudit.py tests/test_reexport.py tests/test_dispatch.py tests/test_dispatch_flow.py tests/test_bounds.py tests/test_phpcs.py tests/test_multiline_secrets.py tests/test_cocoapods.py tests/test_copied.py tests/test_iacresolve.py tests/test_tplfull.py tests/test_php_funcend.py tests/test_filewatch.py tests/test_aspnet.py tests/test_comment_owner.py tests/test_webprobe_slow.py tests/test_webprobe_own.py tests/test_helm_values.py tests/test_jbugs.py tests/test_php_ldapx.py tests/test_jalerts.py tests/test_lows.py tests/test_agentaudit.py tests/test_hostile_input.py tests/test_stalls.py tests/test_alias_escape.py tests/test_docs_cli.py tests/test_lockreaders.py tests/test_logwatch.py tests/test_signins.py tests/test_accounts.py tests/test_logins.py tests/test_short_addresses.py tests/test_round8.py tests/test_scoreboard.py tests/test_bench_deser.py tests/test_stall_r8.py tests/test_urgentmatch.py tests/test_agents_r9.py tests/test_ignore_hostile.py tests/test_alerts_r9.py tests/test_upgrade.py tests/test_install_box.py tests/test_qgaps.py tests/test_orm_sql.py tests/test_walrus_comp.py tests/test_redirect_status.py tests/test_rb_hash_keys.py tests/test_rb_html_safe.py tests/test_php_stored_echo.py tests/test_gojava_misses.py tests/test_deser_xmldecoder.py integrations/github-action/pr-review/test_pr_review.py tests/test_bounds_r10.py tests/test_ci_pr_hide.py tests/test_newuser_r10.py tests/test_noise_r10.py tests/test_r10_recheck.py tests/test_signins_r10.py tests/test_r11_falsealarms.py tests/test_r11_goweak.py tests/test_r11_stalls.py tests/test_r11_baseline.py tests/test_noise_r11.py tests/test_r11_rbphp.py tests/test_r11_twins.py tests/test_r11_p4_recheck.py tests/test_r11_leaks.py tests/test_r11_stalls_part6.py tests/test_newuser_r11.py tests/test_r11_followup.py tests/test_judged_rules.py tests/test_tiers.py tests/test_gate_flows.py tests/test_xfolder.py tests/test_modelcheck.py tests/test_jsrecall.py tests/test_pyrecall.py tests/test_crafted.py tests/test_attackpath_live.py tests/test_r13_p1b.py tests/test_r13_leaks.py tests/test_r13_purge_dash.py tests/test_r13_falsealarms.py tests/test_r13_parity_docs.py tests/test_r13_workflow.py tests/test_check_worth.py tests/test_r14_fp.py tests/test_r14_gate.py tests/test_r14_warn_parity.py tests/test_r14_copied.py tests/test_r14_leaks.py tests/test_r14_purge.py tests/test_php_spaced_calls.py tests/test_repeatable.py tests/test_fixpr.py tests/test_fixpr_more.py tests/test_hits.py tests/test_block.py tests/test_traced_high.py tests/test_r15_features.py tests/test_r15_gate.py tests/test_r16_easy.py tests/test_r17_a.py tests/test_r17_b.py tests/test_r17_c.py tests/test_r17_d.py tests/test_r18_status.py tests/test_r18_x.py tests/test_r18_z.py tests/test_r19_a.py tests/test_r19_b.py tests/test_r19_c.py tests/test_r20_a.py tests/test_r20_b.py tests/test_r21_a.py tests/test_r21_b.py tests/test_r21_c.py tests/test_r22_basic.py tests/test_r23_a.py tests/test_r23_b.py tests/test_r23_c.py tests/test_r24_c.py tests/test_r25_a.py tests/test_r25_b.py tests/test_r26_a.py tests/test_r26_b.py tests/test_r27_a.py tests/test_r27_b.py tests/test_codeql_models.py tests/test_paths_patterns.py tests/test_dom_proto_paths.py tests/test_java_sinks.py tests/test_r28_fixpr.py tests/test_r28_flow.py tests/test_r28_langs.py tests/test_r29_export.py tests/test_r29_firewall.py tests/test_r29_flow.py tests/test_r29_misses.py tests/test_r29_restart.py tests/test_r30_wa.py tests/test_r30_wb.py tests/test_r30_wc.py tests/test_r30_wd.py tests/test_secret_tiers.py tests/test_r31_xa.py tests/test_r31_xb.py tests/test_r31_xc.py tests/test_r31_xd.py tests/test_r32_d.py tests/test_r32_e.py tests/test_r32_a.py tests/test_r32_c.py tests/test_r32_b.py tests/test_r33_ya.py tests/test_r33_yb.py tests/test_r33_yc.py tests/test_r33_yd.py tests/test_bare_locks.py tests/test_jira_datacenter.py tests/test_r34_fleet.py tests/test_fixpr_catalog_flow.py tests/test_r34_hostroot.py tests/test_delivery_own.py tests/test_fixed_versions.py tests/test_fixed_order.py tests/test_history_speed.py tests/test_r34_za.py tests/test_r34_zb.py tests/test_r34_zc.py tests/test_r34_zd.py tests/test_r34_ze.py tests/test_php_libsinks.py tests/test_ruby_captures.py tests/test_review3.py tests/test_fixpr_hostile.py tests/test_ua_rotation.py tests/test_route_imports.py tests/test_swift_closure_speed.py tests/test_r35_pa.py tests/test_r35_pb.py tests/test_r35_pc.py tests/test_r35_pd.py tests/test_r35_ba.py tests/test_r35_bb.py tests/test_r35_bc.py tests/test_r35_bd.py tests/test_r36_review.py tests/test_r36_ba.py tests/test_r36_bb.py tests/test_script_context.py tests/test_metamorphic.py tests/test_regex_time.py tests/test_r37_crashes.py tests/test_r38_unhide.py tests/test_r37_firewall.py tests/test_r38_privlocks.py tests/test_r37_containers.py tests/test_r37_block.py tests/test_delivery_more.py tests/test_domain_hosting.py tests/test_fixpr_hosts.py tests/test_r37_locks.py tests/test_r37_pods.py tests/test_reach_text.py tests/test_r37_obj.py tests/test_r37_rs.py tests/test_r37_kt.py tests/test_r37_g10.py tests/test_r37_g10js.py tests/test_r37_java.py tests/test_r37_pyg10.py tests/test_r37_php.py tests/test_r38_sources.py tests/test_triage_anchor.py tests/test_r39_pa_01.py tests/test_r39_pa_02.py tests/test_r39_pa_03.py tests/test_r39_pa_04.py tests/test_r39_pb_01.py tests/test_r39_pb_02.py tests/test_r39_pb_03.py tests/test_r39_pb_04.py tests/test_r39_pb_05.py tests/test_r39_pc_01.py tests/test_r39_pc_02.py tests/test_r39_pc_03.py tests/test_r39_pd_01.py tests/test_r39_pd_02.py tests/test_r39_pd_03.py tests/test_r39_pd_04.py tests/test_scoreboard_args.py; do
  n=$((n + 1))
  [ $(((n - 1) % parts + 1)) -eq "$part" ] || continue
  [ -z "${LIST_ONLY:-}" ] || { echo "$t"; continue; }
  # a file that compares a clock with its start, or picks a port and hands it on (or needs the machine), runs alone
  if [ "$jobs" -gt 1 ] && ! grep -qE '(time|monotonic|perf_counter|process_time)\(\) *- *(start|started|began|begun|t0?)\b' "$t" \
     && case "$t" in tests/test_block.py|tests/test_r37_block.py|tests/test_install_box.py) false ;; esac; then
    together+=("$t")
  else alone+=("$t"); fi
done
# one file: its PASS line, or FAIL and the end of what it said
one() {
  local t="$1" s=$SECONDS out skipped
  if out=$("$PY" "$t" 2>&1); then
    # a skipped test is not a passed one: the number is said (unittest's own last line)
    skipped=$(printf '%s\n' "$out" | sed -nE 's/^OK \((.*, )?skipped=([0-9]+).*/, \2 skipped/p' | tail -n 1)
    echo "PASS $t ($((SECONDS - s))s$skipped)"
  else echo "FAIL $t"; printf '%s\n' "$out" | tail -n 30; return 1; fi
}
if [ "${#together[@]}" -gt 0 ]; then
  export PY; export -f one
  # python holds the pool: a shell's own background jobs would start the tests with Ctrl-C (SIGINT) ignored.
  # Each file's block is printed whole, in list order.
  "$PY" -I -c '
import concurrent.futures, subprocess, sys
def run(t):
    return subprocess.run(["bash", "-c", "one \"$1\"", "_", t], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
failed = 0
with concurrent.futures.ThreadPoolExecutor(int(sys.argv[1])) as pool:
    for done in pool.map(run, sys.argv[2:]):
        sys.stdout.buffer.write(done.stdout)
        sys.stdout.flush()
        failed |= done.returncode != 0
sys.exit(failed)
' "$jobs" "${together[@]}" || fail=1
fi
for t in tests/test_r40_qa_01.py tests/test_r40_qa_02.py tests/test_r40_qa_03.py tests/test_r40_qa_04.py tests/test_r40_qa_05.py tests/test_r40_qa_06.py tests/test_r40_qb_01.py tests/test_r40_qb_02.py tests/test_r40_qb_03.py tests/test_r40_qb_04.py tests/test_r40_qb_05.py tests/test_r40_qb_06.py tests/test_r40_qc_01.py tests/test_r40_qc_02.py tests/test_r40_qc_03.py tests/test_r40_qc_04.py tests/test_r40_qd_01.py tests/test_r40_qd_02.py tests/test_r40_qe_01.py tests/test_r40_qe_02.py tests/test_r40_qe_03.py ${alone[@]+"${alone[@]}"}; do one "$t" || fail=1; done
[ -z "${LIST_ONLY:-}" ] || exit 0
[ "$part" -eq 1 ] && command -v node >/dev/null 2>&1 && {
  for t in tests/test_vscode.js tests/test_vscode_run.js; do if node "$t"; then echo "PASS $t"; else echo "FAIL $t"; fail=1; fi; done; }
find . -name __pycache__ -prune -exec rm -rf {} +
exit $fail
