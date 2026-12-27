#!/bin/bash
# every python test, from the release folder: bash tests/run_all.sh [python] [K/N]
# K/N runs part K of N; the parts together are the whole list. LIST_ONLY=1 prints the names and runs nothing.
cd "$(dirname "$0")/.." || exit 1
PY="${1:-python3}"; fail=0; part=1; parts=1; n=0
if [ -n "${2:-}" ]; then
  [[ "$2" =~ ^([1-9][0-9]?)/([1-9][0-9]?)$ ]] || { echo "use: run_all.sh [python] [K/N]" >&2; exit 2; }
  part=${BASH_REMATCH[1]}; parts=${BASH_REMATCH[2]}
  [ "$part" -le "$parts" ] || { echo "part $part of $parts does not exist" >&2; exit 2; }
fi
# no test may call out: anything that tries meets a closed port, on this machine only
export http_proxy=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9
export no_proxy=localhost,127.0.0.1,::1 NO_PROXY=localhost,127.0.0.1,::1
# tests make their own repositories: a pull request job's base branch must not be applied to them
unset GITHUB_BASE_REF CI_COMMIT_BRANCH CI_MERGE_REQUEST_DIFF_BASE_SHA CI_MERGE_REQUEST_TARGET_BRANCH_SHA CI_MERGE_REQUEST_TARGET_BRANCH_NAME
unset GITHUB_EVENT_NAME GITHUB_EVENT_PATH GITHUB_REF_NAME GITHUB_REF_TYPE VORWATCH_BASE_BRANCH
# a checkout made on Windows holds no executable bits; npm and install.sh set them on a real install
chmod +x bin/* install.sh tests/fake_cli.py 2>/dev/null
for t in test_appscan.py test_coderules.py parity/test_parity.py parity/test_cloud.py tests/test_next.py tests/test_gaps.py tests/test_gaps_merge.py \
         tests/test_dtrack.py tests/test_code.py tests/test_medium.py tests/test_image.py tests/test_taint.py tests/test_dataclass.py tests/test_devflow.py tests/test_review.py tests/test_mcp.py tests/test_quantum.py tests/test_security.py tests/test_javaflow.py tests/test_webflow.py tests/test_jsflow.py tests/test_jsspecs.py tests/test_depth.py tests/test_qa017.py tests/test_schedule.py tests/test_output.py tests/test_iacrules.py tests/test_k8sdepth.py tests/test_userrules.py tests/test_markup.py tests/test_maven.py tests/test_manifests.py tests/test_falsealarm.py tests/test_false_alarms.py tests/test_falsealarms.py tests/test_exposure_bench.py tests/test_triage_noise.py tests/test_hostchecks.py tests/test_cloudapi.py tests/test_oci.py tests/test_artifacts.py tests/test_secrets2.py tests/test_incremental.py tests/test_prcomment.py tests/test_stdio.py tests/test_aiscan.py tests/test_limits.py tests/test_wiring.py tests/test_pull_sig.py tests/test_iacgaps.py integrations/tests/test_integrations.py tests/test_keycheck.py tests/test_annotate_active.py tests/test_engines.py tests/test_tracee.py tests/test_cvehistory.py tests/test_langgap.py tests/test_trivy_pains.py tests/test_trivygap.py tests/test_swiss.py tests/test_malware.py tests/test_watchmore.py tests/test_policy.py tests/test_newuser.py tests/test_open_parity.py tests/test_checks.py tests/test_bugsweep.py tests/test_langrules.py tests/test_notify_more.py tests/test_notify_push.py tests/test_ci_hosts.py tests/test_ticketpath.py tests/test_easy.py tests/test_patterns.py tests/test_cloudrules.py tests/test_behave.py tests/test_xfile.py tests/test_typeflow.py tests/test_redos.py tests/test_deepsecrets.py tests/test_packedsecrets.py tests/test_reach.py tests/test_reach_fn.py tests/test_callgraph.py tests/test_callgraph_more.py tests/test_osvdb.py tests/test_yaml.py tests/test_fixplan.py tests/test_cli_offline.py tests/test_purge.py tests/test_purge_copy.py tests/test_retest.py tests/test_hang.py tests/test_regress2.py tests/test_libgap.py tests/test_sweep.py tests/test_honest.py tests/test_round2.py tests/test_fpfix.py tests/test_leaks.py tests/test_ticketclose.py tests/test_send.py tests/test_morelocks.py tests/test_openvex.py tests/test_annotations.py tests/test_userflow.py tests/test_userflow_langs.py tests/test_starter_rules.py tests/test_ktflow.py tests/test_blockflow.py tests/test_cpan.py tests/test_helmrender.py tests/test_fuzzfix.py tests/test_opsfix.py tests/test_cheapup.py tests/test_redteam.py tests/test_redact.py tests/test_mask2.py tests/test_mask3.py tests/test_bare.py tests/test_server2.py tests/test_deepen_online.py tests/test_deepen_real.py tests/test_web_real.py tests/test_fleetpull.py tests/test_hostaudit.py tests/test_reexport.py tests/test_dispatch.py tests/test_dispatch_flow.py tests/test_bounds.py tests/test_phpcs.py tests/test_multiline_secrets.py tests/test_cocoapods.py tests/test_copied.py tests/test_iacresolve.py tests/test_tplfull.py tests/test_php_funcend.py tests/test_filewatch.py tests/test_aspnet.py tests/test_comment_owner.py tests/test_webprobe_slow.py tests/test_webprobe_own.py tests/test_helm_values.py tests/test_jbugs.py tests/test_php_ldapx.py tests/test_jalerts.py tests/test_lows.py tests/test_agentaudit.py tests/test_hostile_input.py tests/test_stalls.py tests/test_alias_escape.py tests/test_docs_cli.py tests/test_lockreaders.py tests/test_logwatch.py tests/test_signins.py tests/test_round8.py tests/test_scoreboard.py tests/test_stall_r8.py tests/test_urgentmatch.py tests/test_agents_r9.py tests/test_ignore_hostile.py tests/test_alerts_r9.py tests/test_upgrade.py tests/test_install_box.py tests/test_qgaps.py tests/test_orm_sql.py tests/test_walrus_comp.py tests/test_redirect_status.py tests/test_rb_hash_keys.py tests/test_gojava_misses.py tests/test_deser_xmldecoder.py integrations/github-action/pr-review/test_pr_review.py tests/test_bounds_r10.py tests/test_ci_pr_hide.py tests/test_newuser_r10.py tests/test_noise_r10.py tests/test_r10_recheck.py tests/test_signins_r10.py tests/test_r11_falsealarms.py tests/test_r11_goweak.py tests/test_r11_stalls.py tests/test_r11_baseline.py tests/test_noise_r11.py tests/test_r11_rbphp.py tests/test_r11_twins.py tests/test_r11_p4_recheck.py tests/test_r11_leaks.py tests/test_r11_stalls_part6.py tests/test_newuser_r11.py tests/test_r11_followup.py tests/test_judged_rules.py tests/test_tiers.py tests/test_gate_flows.py tests/test_modelcheck.py tests/test_jsrecall.py tests/test_pyrecall.py tests/test_crafted.py tests/test_attackpath_live.py tests/test_r13_p1b.py tests/test_r13_leaks.py tests/test_r13_purge_dash.py tests/test_r13_falsealarms.py tests/test_r13_parity_docs.py tests/test_r13_workflow.py; do
  n=$((n + 1))
  [ $(((n - 1) % parts + 1)) -eq "$part" ] || continue
  [ -z "${LIST_ONLY:-}" ] || { echo "$t"; continue; }
  s=$SECONDS
  if out=$("$PY" "$t" 2>&1); then
    # a skipped test is not a passed one: the number is said (unittest's own last line)
    skipped=$(printf '%s\n' "$out" | sed -nE 's/^OK \((.*, )?skipped=([0-9]+).*/, \2 skipped/p' | tail -n 1)
    echo "PASS $t ($((SECONDS - s))s$skipped)"
  else echo "FAIL $t"; printf '%s\n' "$out" | tail -n 30; fail=1; fi
done
[ -z "${LIST_ONLY:-}" ] || exit 0
[ "$part" -eq 1 ] && command -v node >/dev/null 2>&1 && {
  for t in tests/test_vscode.js tests/test_vscode_run.js; do if node "$t"; then echo "PASS $t"; else echo "FAIL $t"; fail=1; fi; done; }
find . -name __pycache__ -prune -exec rm -rf {} +
exit $fail
