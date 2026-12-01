import { useEffect, useState } from "react";
import { apiClient, ApiClientError } from "../../services/apiClient";
import type { FeedbackLifecycleResponse, ModelMetadataResponse } from "../../types/api";
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";
import { Tooltip } from "../../components/ui/Tooltip";

const METRIC_EXPLANATIONS = {
  accuracy: "Fraction of total evaluated URLs classified correctly. Can mislead when datasets are imbalanced.",
  precision: "Share of flagged phishing URLs that are actually phishing. Higher precision means fewer false alarms on legitimate sites.",
  recall: "Share of actual phishing URLs detected by the model. Higher recall reduces missed phishing attacks (false negatives).",
  f1: "Harmonic mean balancing Precision and Recall into one comparative score.",
  roc_auc: "Probability that a randomly chosen phishing URL receives a higher risk score than a benign URL across thresholds.",
  pr_auc: "Precision-Recall Area Under Curve — emphasizes detection precision and recall across phishing threshold cutoffs.",
  brier: "Mean squared error of predicted probabilities against empirical outcomes (lower is better calibrated).",
  ece: "Expected Calibration Error — average gap between stated confidence probabilities and observed phishing rates (lower is better).",
};

export function ModelPerformancePage() {
  const [data, setData] = useState<ModelMetadataResponse | null>(null);
  const [lifecycle, setLifecycle] = useState<FeedbackLifecycleResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedModelIdx, setSelectedModelIdx] = useState<number | null>(null);

  useEffect(() => {
    let active = true;
    const loadLifecycle =
      typeof apiClient.getFeedbackLifecycle === "function"
        ? apiClient.getFeedbackLifecycle()
        : Promise.reject(new Error("unavailable"));

    Promise.allSettled([apiClient.getModelMetadata(), loadLifecycle])
      .then(([metaRes, lifeRes]) => {
        if (!active) return;
        if (metaRes.status === "fulfilled") {
          setData(metaRes.value);
        } else {
          const err = metaRes.reason;
          setError(err instanceof ApiClientError ? err.message : "Failed to load model metadata.");
        }
        if (lifeRes.status === "fulfilled") {
          setLifecycle(lifeRes.value);
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  if (loading) {
    return (
      <Card>
        <p className="text-sm text-[#51607E]">Loading detection engine metrics…</p>
      </Card>
    );
  }

  if (error || !data) {
    return (
      <div
        role="alert"
        className="rounded-2xl border border-[#FECACA] bg-[#FEF2F2] p-5 text-sm text-[#991B1B]"
      >
        {error || "Model metrics unavailable."}
      </div>
    );
  }

  const defaultIdx = Math.max(
    0,
    data.metrics.findIndex((m) => String(m.model ?? "").includes("Platt"))
  );
  const activeIdx = selectedModelIdx !== null && data.metrics[selectedModelIdx] ? selectedModelIdx : defaultIdx;
  const activeMetric = data.metrics[activeIdx] || {};
  const plattRow = data.metrics[defaultIdx] || {};

  const cm = Array.isArray(activeMetric.confusion_matrix)
    ? (activeMetric.confusion_matrix as number[][])
    : null;
  const topImportances = data.feature_importances.slice(0, 12);
  const maxImp = Math.max(0.01, ...topImportances.map((f) => f.importance));

  const formatNum = (val: unknown, digits = 3) =>
    typeof val === "number" && Number.isFinite(val) ? val.toFixed(digits) : "N/A";
  const formatPct = (val: unknown, digits = 1) =>
    typeof val === "number" && Number.isFinite(val) ? `${(val * 100).toFixed(digits)}%` : "N/A";

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-extrabold text-[#071B50]">
          Detection Engine: Evaluation, Generalization &amp; Calibration
        </h1>
        <p className="mt-1 text-sm text-[#51607E]">
          Evaluates URL lexical models using a domain-disjoint split (zero shared registrable domains across train, calibration, and test partitions).
        </p>
      </div>

      {/* Model Overview Strip */}
      <Card>
        <h2 className="text-base font-bold text-[#071B50]">A. Model &amp; Dataset Overview</h2>
        <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4 text-xs">
          <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] p-3">
            <div className="text-[#51607E]">Classifier Architecture</div>
            <div className="mt-1 font-bold text-[#071B50]">
              {data.training.model_saved || "Soft-Voting Ensemble (RF + HGB)"}
            </div>
          </div>
          <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] p-3">
            <div className="text-[#51607E]">Probability Calibrator</div>
            <div className="mt-1 font-bold text-[#071B50]">
              {data.training.calibrator_saved || data.calibration.method || "Platt Sigmoid"}
            </div>
          </div>
          <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] p-3">
            <div className="text-[#51607E]">Evaluation Split Discipline</div>
            <div className="mt-1 font-bold text-[#071B50]">
              {data.training.split_strategy || "GroupShuffleSplit"} (
              {data.training.domain_overlap ?? 0} overlap)
            </div>
          </div>
          <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] p-3">
            <div className="text-[#51607E]">Held-Out Test Partition</div>
            <div className="mt-1 font-bold text-[#071B50]">
              {typeof data.training.rows_test === "number"
                ? `${data.training.rows_test.toLocaleString()} URLs · ${(data.training.domains_test ?? 0).toLocaleString()} domains`
                : "Held-out domain-disjoint split"}
            </div>
          </div>
        </div>
      </Card>

      {/* Primary KPI Grid with Tooltips */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Card padded={false} className="p-4">
          <div className="flex items-center justify-between text-xs font-semibold text-[#51607E]">
            <span>Holdout Accuracy</span>
            <Tooltip text={METRIC_EXPLANATIONS.accuracy} />
          </div>
          <div className="mt-1 text-2xl font-extrabold text-[#071B50]">
            {formatPct(plattRow.accuracy)}
          </div>
        </Card>
        <Card padded={false} className="p-4">
          <div className="flex items-center justify-between text-xs font-semibold text-[#51607E]">
            <span>F1-Score (Platt)</span>
            <Tooltip text={METRIC_EXPLANATIONS.f1} />
          </div>
          <div className="mt-1 text-2xl font-extrabold text-[#071B50]">
            {formatNum(plattRow.f1)}
          </div>
        </Card>
        <Card padded={false} className="p-4">
          <div className="flex items-center justify-between text-xs font-semibold text-[#51607E]">
            <span>ROC-AUC</span>
            <Tooltip text={METRIC_EXPLANATIONS.roc_auc} />
          </div>
          <div className="mt-1 text-2xl font-extrabold text-[#1760E8]">
            {formatNum(plattRow.roc_auc)}
          </div>
        </Card>
        <Card padded={false} className="p-4">
          <div className="flex items-center justify-between text-xs font-semibold text-[#51607E]">
            <span>Expected Calibration Error</span>
            <Tooltip text={METRIC_EXPLANATIONS.ece} />
          </div>
          <div className="mt-1 text-2xl font-extrabold text-[#071B50]">
            {formatNum(plattRow.ece, 4)}
          </div>
        </Card>
      </div>

      {/* Candidate Benchmark Table */}
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-bold text-[#071B50]">
              B. Benchmark Comparison Across Candidate Models
            </h2>
            <p className="mt-0.5 text-xs text-[#51607E]">
              Click any model row to inspect its held-out confusion matrix below.
            </p>
          </div>
          <Badge tone="neutral">{data.metrics.length} evaluated models</Badge>
        </div>

        <div className="mt-3 overflow-x-auto rounded-xl border border-[#E8E7F2]">
          <table className="min-w-full divide-y divide-[#E8E7F2] text-left text-xs">
            <thead className="bg-[#F8F8FF] text-[#51607E]">
              <tr>
                <th className="px-3 py-2 font-semibold">Model</th>
                <th className="px-3 py-2 font-semibold">
                  <span className="inline-flex items-center gap-1">
                    Accuracy <Tooltip text={METRIC_EXPLANATIONS.accuracy} />
                  </span>
                </th>
                <th className="px-3 py-2 font-semibold">
                  <span className="inline-flex items-center gap-1">
                    Precision <Tooltip text={METRIC_EXPLANATIONS.precision} />
                  </span>
                </th>
                <th className="px-3 py-2 font-semibold">
                  <span className="inline-flex items-center gap-1">
                    Recall <Tooltip text={METRIC_EXPLANATIONS.recall} />
                  </span>
                </th>
                <th className="px-3 py-2 font-semibold">
                  <span className="inline-flex items-center gap-1">
                    F1 <Tooltip text={METRIC_EXPLANATIONS.f1} />
                  </span>
                </th>
                <th className="px-3 py-2 font-semibold">ROC-AUC</th>
                <th className="px-3 py-2 font-semibold">
                  <span className="inline-flex items-center gap-1">
                    PR-AUC <Tooltip text={METRIC_EXPLANATIONS.pr_auc} />
                  </span>
                </th>
                <th className="px-3 py-2 font-semibold">
                  <span className="inline-flex items-center gap-1">
                    Brier <Tooltip text={METRIC_EXPLANATIONS.brier} />
                  </span>
                </th>
                <th className="px-3 py-2 font-semibold">ECE</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#F1F2FA] bg-white">
              {data.metrics.map((m, idx) => {
                const isSelected = idx === activeIdx;
                return (
                  <tr
                    key={idx}
                    onClick={() => setSelectedModelIdx(idx)}
                    className={`cursor-pointer transition-colors ${
                      isSelected ? "bg-[#EFF6FF]" : "hover:bg-[#F8F9FE]"
                    }`}
                  >
                    <td className="px-3 py-2 font-semibold text-[#071B50]">
                      <button
                        type="button"
                        onClick={() => setSelectedModelIdx(idx)}
                        className="text-left hover:text-[#1760E8] cursor-pointer"
                      >
                        {String(m.model ?? "")}
                      </button>
                    </td>
                    <td className="px-3 py-2 font-mono">{formatNum(m.accuracy, 4)}</td>
                    <td className="px-3 py-2 font-mono">{formatNum(m.precision, 4)}</td>
                    <td className="px-3 py-2 font-mono">{formatNum(m.recall, 4)}</td>
                    <td className="px-3 py-2 font-mono">{formatNum(m.f1, 4)}</td>
                    <td className="px-3 py-2 font-mono font-bold text-[#1760E8]">
                      {formatNum(m.roc_auc, 4)}
                    </td>
                    <td className="px-3 py-2 font-mono">{formatNum(m.pr_auc, 4)}</td>
                    <td className="px-3 py-2 font-mono">{formatNum(m.brier_score, 4)}</td>
                    <td className="px-3 py-2 font-mono">{formatNum(m.ece, 4)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Card>

      {/* Confusion Matrix + Calibration Explanation */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-base font-bold text-[#071B50]">
              C. Confusion Matrix ({String(activeMetric.model ?? "Selected Model")})
            </h2>
            <select
              aria-label="Select evaluated model for confusion matrix"
              value={activeIdx}
              onChange={(e) => setSelectedModelIdx(Number(e.target.value))}
              className="h-8 rounded-full border border-[#D4D7EE] bg-white px-3 text-xs font-semibold text-[#071B50]"
            >
              {data.metrics.map((m, idx) => (
                <option key={idx} value={idx}>
                  {String(m.model ?? `Model ${idx + 1}`)}
                </option>
              ))}
            </select>
          </div>
          <p className="mt-1 text-xs text-[#51607E]">
            Counts on the held-out domain-disjoint evaluation split at default 0.50 operating threshold.
          </p>

          {cm && cm.length === 2 && cm[0].length === 2 && cm[1].length === 2 ? (
            <div className="mt-3 grid grid-cols-2 gap-2.5 text-xs">
              <div className="rounded-xl border border-[#A7F3D0] bg-[#ECFDF5] p-3">
                <div className="font-semibold text-[#065F46]">True Legitimate (TN)</div>
                <div className="mt-1 font-mono text-lg font-extrabold text-[#065F46]">
                  {Number(cm[0][0]).toLocaleString()}
                </div>
                <div className="text-[11px] text-[#047857]">Benign URLs correctly cleared</div>
              </div>
              <div className="rounded-xl border border-[#FDE68A] bg-[#FFFBEB] p-3">
                <div className="font-semibold text-[#92400E]">False Alarm (FP)</div>
                <div className="mt-1 font-mono text-lg font-extrabold text-[#92400E]">
                  {Number(cm[0][1]).toLocaleString()}
                </div>
                <div className="text-[11px] text-[#B45309]">
                  FPR: {formatPct(activeMetric.fpr, 2)} (benign flagged)
                </div>
              </div>
              <div className="rounded-xl border border-[#FECACA] bg-[#FEF2F2] p-3">
                <div className="font-semibold text-[#991B1B]">Missed Phishing (FN)</div>
                <div className="mt-1 font-mono text-lg font-extrabold text-[#991B1B]">
                  {Number(cm[1][0]).toLocaleString()}
                </div>
                <div className="text-[11px] text-[#B91C1C]">
                  FNR: {formatPct(activeMetric.fnr, 2)} (phishing missed)
                </div>
              </div>
              <div className="rounded-xl border border-[#BFDBFE] bg-[#EFF6FF] p-3">
                <div className="font-semibold text-[#1E40AF]">True Phishing (TP)</div>
                <div className="mt-1 font-mono text-lg font-extrabold text-[#1E40AF]">
                  {Number(cm[1][1]).toLocaleString()}
                </div>
                <div className="text-[11px] text-[#1D4ED8]">Phishing URLs detected</div>
              </div>
            </div>
          ) : (
            <p className="mt-3 text-xs text-[#64748B]">
              Confusion matrix counts are unavailable for this model entry.
            </p>
          )}
        </Card>

        <Card>
          <h2 className="text-base font-bold text-[#071B50]">D. Probability Calibration &amp; Limits</h2>
          <p className="mt-1 text-xs text-[#51607E]">
            Calibration maps raw ensemble scores to observed empirical risk frequencies on a separate calibration fold (
            {(data.calibration.calibration_domains ?? 0).toLocaleString()} held-out domains).
          </p>

          <div className="mt-3 grid grid-cols-2 gap-2.5 text-xs">
            <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F8FF] p-3">
              <div className="text-[#51607E]">Uncalibrated ECE → Platt ECE</div>
              <div className="mt-1 font-mono text-sm font-bold text-[#071B50]">
                {formatNum(data.calibration.uncalibrated_ece, 4)} →{" "}
                <span className="text-[#1760E8]">{formatNum(data.calibration.calibrated_ece, 4)}</span>
              </div>
            </div>
            <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F8FF] p-3">
              <div className="text-[#51607E]">Uncalibrated Brier → Platt Brier</div>
              <div className="mt-1 font-mono text-sm font-bold text-[#071B50]">
                {formatNum(data.calibration.uncalibrated_brier, 4)} →{" "}
                <span className="text-[#1760E8]">{formatNum(data.calibration.calibrated_brier, 4)}</span>
              </div>
            </div>
          </div>

          <div className="mt-3 overflow-x-auto rounded-xl border border-[#E8E7F2]">
            <table className="min-w-full divide-y divide-[#E8E7F2] text-left text-xs">
              <thead className="bg-[#F8F8FF] text-[#51607E]">
                <tr>
                  <th className="px-3 py-1.5 font-semibold">Probability Bin</th>
                  <th className="px-3 py-1.5 font-semibold">Mean Confidence</th>
                  <th className="px-3 py-1.5 font-semibold">Empirical Positive</th>
                  <th className="px-3 py-1.5 font-semibold">Samples</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F1F2FA] bg-white">
                {data.calibration.bins_platt.map((bin) => (
                  <tr key={bin.range}>
                    <td className="px-3 py-1.5 font-mono text-[#071B50]">{bin.range}</td>
                    <td className="px-3 py-1.5 font-mono">{bin.confidence.toFixed(3)}</td>
                    <td className="px-3 py-1.5 font-mono font-semibold text-[#1760E8]">
                      {bin.accuracy.toFixed(3)}
                    </td>
                    <td className="px-3 py-1.5 font-mono text-[#51607E]">{bin.count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-2.5 text-[11px] leading-relaxed text-[#51607E]">
            <strong>Calibration Boundary:</strong> Platt calibration aligns historical holdout frequencies, but unseen live campaigns may shift base rates. A probability never guarantees ground truth.
          </p>
        </Card>
      </div>

      {/* Global Feature Importances & Dataset Disclosure */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <Card className="lg:col-span-7">
          <h2 className="text-base font-bold text-[#071B50]">
            E. Global Lexical Feature Weights (Holdout Split)
          </h2>
          <p className="mt-0.5 text-xs text-[#51607E]">
            Measures aggregate predictive contribution across held-out evaluation samples — does not prove causal attribution on any single scanned URL.
          </p>
          <div className="mt-4 space-y-2.5">
            {topImportances.map((item) => (
              <div key={item.feature} className="space-y-1">
                <div className="flex justify-between text-xs">
                  <span className="font-mono font-medium text-[#071B50]">{item.feature}</span>
                  <span className="font-mono text-[#51607E]">{item.importance.toFixed(4)}</span>
                </div>
                <div className="h-2.5 w-full overflow-hidden rounded-full bg-[#ECECF6]">
                  <div
                    className="h-full rounded-full bg-[#1760E8]"
                    style={{ width: `${Math.max(4, (item.importance / maxImp) * 100)}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </Card>

        <Card className="lg:col-span-5">
          <h2 className="text-base font-bold text-[#071B50]">Dataset &amp; Evaluation Caveats</h2>
          <dl className="mt-3 space-y-2 text-xs text-[#2B3B5E]">
            <div>
              <dt className="font-semibold text-[#51607E]">Primary Corpus</dt>
              <dd>{data.dataset.name || "PhiUSIIL + Curated URLs"}</dd>
            </div>
            <div>
              <dt className="font-semibold text-[#51607E]">Source Attribution</dt>
              <dd>{data.dataset.source || "UCI ML Repository Dataset 967"}</dd>
            </div>
            <div>
              <dt className="font-semibold text-[#51607E]">Calibration Method</dt>
              <dd className="font-mono">{data.calibration.method || "platt_sigmoid"}</dd>
            </div>
          </dl>
          <div className="mt-4 rounded-xl border border-[#FDE68A] bg-[#FFFBEB] p-3 text-xs leading-relaxed text-[#92400E]">
            <strong>Evaluation Limitation:</strong> Benchmark metrics reflect domain-disjoint historical datasets and will degrade if adversaries craft URL structures absent from training corpora or hide lures exclusively in post-click webpage DOM content.
          </div>
        </Card>
      </div>

      {/* Controlled Human-in-the-Loop Feedback & Model Governance */}
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-bold text-[#071B50]">
              F. Human-in-the-Loop Feedback &amp; Model Governance
            </h2>
            <p className="mt-0.5 text-xs text-[#51607E]">
              User feedback enters offline validation separately and never retrains or replaces production weights automatically.
            </p>
          </div>
          <Badge tone="neutral">
            Auto-Retraining: {lifecycle?.automatic_training_enabled ? "Enabled" : "Disabled"}
          </Badge>
        </div>

        {lifecycle ? (
          <div className="mt-4 space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4 text-xs">
              <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] p-3">
                <div className="font-semibold text-[#51607E]">Feedback Collected</div>
                <div className="mt-1 text-lg font-extrabold text-[#071B50]">
                  {lifecycle.feedback_summary.total}
                </div>
                <div className="mt-1 text-[11px] text-[#51607E]">
                  Pending validation: <strong>{lifecycle.feedback_summary.pending_validation ?? 0}</strong> · Conflicts: <strong>{lifecycle.feedback_summary.conflicts ?? 0}</strong>
                </div>
              </div>

              <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] p-3">
                <div className="font-semibold text-[#51607E]">Feedback Included in Curation</div>
                <div className="mt-1 text-lg font-extrabold text-[#071B50]">
                  {lifecycle.feedback_summary.accepted_candidates ?? 0} accepted · {lifecycle.feedback_summary.curated_samples ?? 0} curated
                </div>
                <div className="mt-1 text-[11px] text-[#51607E]">
                  Rejected: <strong>{lifecycle.feedback_summary.rejected ?? 0}</strong> · Duplicates: <strong>{lifecycle.feedback_summary.duplicates ?? 0}</strong>
                </div>
              </div>

              <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] p-3">
                <div className="font-semibold text-[#51607E]">Candidate Model Evaluated</div>
                <div className="mt-1 text-sm font-bold text-[#071B50]">
                  {lifecycle.latest_candidate ? lifecycle.latest_candidate.version_id : "None evaluated yet"}
                </div>
                <div className="mt-1 text-[11px] text-[#51607E]">
                  {lifecycle.latest_candidate ? (
                    <>
                      Status: <strong>{lifecycle.latest_candidate.status}</strong> · Gates:{" "}
                      <strong>{lifecycle.latest_candidate.gate_passed ? "Passed" : "Rejected"}</strong>
                    </>
                  ) : (
                    "Offline evaluation via train.py --feedback-csv required"
                  )}
                </div>
              </div>

              <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] p-3">
                <div className="font-semibold text-[#51607E]">Candidate Model Promoted</div>
                <div className="mt-1 font-mono text-sm font-bold text-[#1760E8] break-all">
                  {lifecycle.production_version}
                </div>
                <div className="mt-1 text-[11px] text-[#51607E]">
                  SHA-256: <code className="font-mono">{lifecycle.production_hash_prefix || "verified"}</code> · Rollback:{" "}
                  <strong>{lifecycle.rollback_available ? "Available" : "Baseline"}</strong>
                </div>
              </div>
            </div>

            <div className="rounded-xl border border-[#DCE1F5] bg-[#F8F9FE] px-3 py-2 text-[11px] text-[#2B3B5E]">
              <strong>Governance Boundary:</strong> Curating feedback, retraining candidate models against domain-disjoint held-out splits, gate promotion, and rollback are strictly offline local-operator workflows (<code>feedback_pipeline.py</code> / loopback token-guarded operator API) and are disabled for public web users. Candidate/rollback pipeline verification used isolated synthetic datasets; baseline production model artifacts remain unchanged unless real held-out evaluation gates pass offline.
            </div>
          </div>
        ) : (
          <p className="mt-3 text-xs text-[#64748B]">
            Live feedback lifecycle telemetry unavailable; automatic model modification remains disabled.
          </p>
        )}
      </Card>
    </div>
  );
}
