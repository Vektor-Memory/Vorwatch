#!/bin/bash
# every python test, from the release folder: bash tests/run_all.sh [python]
cd "$(dirname "$0")/.." || exit 1
PY="${1:-python3}"; fail=0
# no test may call out: anything that tries meets a closed port, on this machine only
export http_proxy=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9
export no_proxy=localhost,127.0.0.1,::1 NO_PROXY=localhost,127.0.0.1,::1
# tests make their own repositories: a pull request job's base branch must not be applied to them
unset GITHUB_BASE_REF CI_COMMIT_BRANCH CI_MERGE_REQUEST_DIFF_BASE_SHA CI_MERGE_REQUEST_TARGET_BRANCH_SHA CI_MERGE_REQUEST_TARGET_BRANCH_NAME
# a checkout made on Windows holds no executable bits; npm and install.sh set them on a real install
chmod +x bin/* install.sh tests/fake_cli.py 2>/dev/null
for t in test_appscan.py test_coderules.py parity/test_parity.py parity/test_cloud.py tests/test_next.py tests/test_gaps.py tests/test_gaps_merge.py \
         tests/test_dtrack.py tests/test_code.py tests/test_medium.py tests/test_image.py tests/test_taint.py tests/test_dataclass.py tests/test_devflow.py tests/test_review.py tests/test_mcp.py tests/test_quantum.py tests/test_security.py tests/test_javaflow.py tests/test_webflow.py tests/test_jsflow.py tests/test_jsspecs.py tests/test_depth.py tests/test_qa017.py tests/test_schedule.py tests/test_output.py tests/test_iacrules.py tests/test_k8sdepth.py tests/test_userrules.py tests/test_markup.py tests/test_maven.py tests/test_manifests.py tests/test_falsealarm.py tests/test_falsealarms.py tests/test_exposure_bench.py tests/test_triage_noise.py tests/test_hostchecks.py tests/test_cloudapi.py tests/test_oci.py tests/test_artifacts.py tests/test_secrets2.py tests/test_incremental.py tests/test_prcomment.py tests/test_stdio.py tests/test_aiscan.py tests/test_limits.py tests/test_wiring.py tests/test_pull_sig.py tests/test_iacgaps.py integrations/tests/test_integrations.py tests/test_keycheck.py tests/test_annotate_active.py tests/test_engines.py tests/test_tracee.py tests/test_cvehistory.py tests/test_langgap.py tests/test_trivy_pains.py tests/test_trivygap.py tests/test_swiss.py tests/test_malware.py tests/test_watchmore.py tests/test_policy.py tests/test_newuser.py tests/test_open_parity.py tests/test_checks.py tests/test_bugsweep.py tests/test_langrules.py tests/test_notify_more.py tests/test_ci_hosts.py tests/test_ticketpath.py tests/test_easy.py tests/test_patterns.py tests/test_cloudrules.py tests/test_behave.py tests/test_xfile.py tests/test_redos.py tests/test_deepsecrets.py tests/test_packedsecrets.py tests/test_reach.py tests/test_reach_fn.py tests/test_osvdb.py tests/test_yaml.py tests/test_fixplan.py tests/test_cli_offline.py tests/test_purge.py tests/test_retest.py tests/test_libgap.py tests/test_sweep.py tests/test_honest.py tests/test_round2.py tests/test_fpfix.py tests/test_leaks.py tests/test_ticketclose.py tests/test_morelocks.py tests/test_openvex.py tests/test_userflow.py tests/test_userflow_langs.py tests/test_starter_rules.py tests/test_ktflow.py tests/test_cpan.py tests/test_helmrender.py tests/test_fuzzfix.py tests/test_opsfix.py tests/test_cheapup.py tests/test_redteam.py tests/test_redact.py tests/test_mask2.py tests/test_mask3.py tests/test_bare.py tests/test_server2.py tests/test_deepen_online.py tests/test_deepen_real.py tests/test_web_real.py integrations/github-action/pr-review/test_pr_review.py; do
  s=$SECONDS
  if out=$("$PY" "$t" 2>&1); then echo "PASS $t ($((SECONDS - s))s)"; else echo "FAIL $t"; printf '%s\n' "$out" | tail -n 30; fail=1; fi
done
command -v node >/dev/null 2>&1 && { node tests/test_vscode.js || fail=1; node tests/test_vscode_run.js || fail=1; }
find . -name __pycache__ -prune -exec rm -rf {} +
exit $fail
