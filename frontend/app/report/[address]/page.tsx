"use client";

import { useState, useEffect } from "react";
import { useParams, useRouter } from "next/navigation";
import { ArrowLeft, Download, FileText, AlertTriangle, CheckCircle, ExternalLink, Activity } from "lucide-react";
import GraphViz from "../../components/GraphViz";

export default function ReportPage() {
  const params = useParams();
  const router = useRouter();
  const address = params.address as string;
  
  const [report, setReport] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (address) {
      fetchReport();
    }
  }, [address]);

  const fetchReport = async () => {
    setLoading(true);
    setError(null);
    
    try {
      const apiUrl = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';
      const res = await fetch(`${apiUrl}/investigate/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ address })
      });

      if (!res.ok) {
        const errorData = await res.json();
        throw new Error(errorData.detail || "Failed to generate report");
      }

      const data = await res.json();
      setReport(data);
    } catch (e: any) {
      console.error(e);
      setError(e.message || "Failed to load report");
    } finally {
      setLoading(false);
    }
  };

  const exportReport = (format: 'json' | 'markdown') => {
    if (!report) return;
    
    let content = '';
    let filename = '';
    let mimeType = '';
    
    if (format === 'json') {
      content = JSON.stringify(report.report, null, 2);
      filename = `blockdawg-report-${address}-${Date.now()}.json`;
      mimeType = 'application/json';
    } else {
      content = report.human_readable_report || '';
      filename = `blockdawg-report-${address}-${Date.now()}.md`;
      mimeType = 'text/markdown';
    }
    
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (loading) {
    return (
      <main className="min-h-screen bg-slate-950 text-slate-100 p-8">
        <div className="max-w-7xl mx-auto">
          <div className="flex items-center justify-center h-96">
            <div className="text-center">
              <Activity className="animate-spin mx-auto mb-4" size={48} />
              <p className="text-slate-400">Generating investigation report...</p>
            </div>
          </div>
        </div>
      </main>
    );
  }

  if (error) {
    return (
      <main className="min-h-screen bg-slate-950 text-slate-100 p-8">
        <div className="max-w-7xl mx-auto">
          <button
            onClick={() => router.push('/')}
            className="mb-6 flex items-center gap-2 text-slate-400 hover:text-slate-200"
          >
            <ArrowLeft size={18} />
            Back to Investigation
          </button>
          <div className="bg-red-900/20 border border-red-900 p-6 rounded-xl">
            <p className="text-red-400 flex items-center gap-2">
              <AlertTriangle size={18} />
              {error}
            </p>
          </div>
        </div>
      </main>
    );
  }

  if (!report) {
    return null;
  }

  const reportData = report.report || {};
  const riskAssessment = reportData.risk_assessment || {};
  const keyAddresses = reportData.key_addresses || [];
  const fundPaths = reportData.fund_flow_paths || [];

  return (
    <main className="min-h-screen bg-slate-950 text-slate-100 p-8">
      <div className="max-w-7xl mx-auto space-y-8">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-slate-800 pb-6">
          <div className="flex items-center gap-4">
            <button
              onClick={() => router.push('/')}
              className="text-slate-400 hover:text-slate-200"
            >
              <ArrowLeft size={20} />
            </button>
            <div>
              <h1 className="text-3xl font-bold bg-gradient-to-r from-blue-400 to-purple-500 bg-clip-text text-transparent">
                Investigation Report
              </h1>
              <p className="text-slate-400 mt-1 font-mono text-sm">{address}</p>
            </div>
          </div>
          <div className="flex gap-2">
            <button
              onClick={() => exportReport('markdown')}
              className="px-4 py-2 bg-slate-800 hover:bg-slate-700 rounded-lg flex items-center gap-2 text-sm"
            >
              <FileText size={16} />
              Export MD
            </button>
            <button
              onClick={() => exportReport('json')}
              className="px-4 py-2 bg-slate-800 hover:bg-slate-700 rounded-lg flex items-center gap-2 text-sm"
            >
              <Download size={16} />
              Export JSON
            </button>
          </div>
        </div>

        {/* Executive Summary */}
        <div className="bg-slate-900/50 p-6 rounded-xl border border-slate-800">
          <h2 className="text-2xl font-semibold mb-4">Executive Summary</h2>
          <div className="prose prose-invert max-w-none">
            <p className="text-slate-300 leading-relaxed whitespace-pre-wrap">
              {reportData.executive_summary || "No summary available."}
            </p>
          </div>
        </div>

        {/* Graph Visualization */}
        {report.graph_visualization && (
          <div className="bg-slate-900/50 p-6 rounded-xl border border-slate-800">
            <h2 className="text-2xl font-semibold mb-4">Transaction Graph</h2>
            <GraphViz data={report.graph_visualization} />
          </div>
        )}

        {/* Fund Flow Paths */}
        {fundPaths.length > 0 && (
          <div className="bg-slate-900/50 p-6 rounded-xl border border-slate-800">
            <h2 className="text-2xl font-semibold mb-4">Fund Flow Paths</h2>
            <div className="space-y-6">
              {fundPaths.map((path: any, idx: number) => (
                <div key={idx} className="bg-slate-950 p-4 rounded-lg border border-slate-800">
                  <h3 className="text-lg font-semibold mb-2">
                    Path {idx + 1}: {path.description || "Unknown Pattern"}
                  </h3>
                  <p className="text-sm text-slate-400 mb-3">Risk Level: {path.risk || "Unknown"}</p>
                  <ul className="space-y-1">
                    {path.steps?.map((step: string, stepIdx: number) => (
                      <li key={stepIdx} className="text-sm text-slate-300 font-mono">
                        {stepIdx + 1}. {step}
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Key Addresses */}
        {keyAddresses.length > 0 && (
          <div className="bg-slate-900/50 p-6 rounded-xl border border-slate-800">
            <h2 className="text-2xl font-semibold mb-4">Key Addresses Identified</h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {keyAddresses.map((addr: any, idx: number) => (
                <div key={idx} className="bg-slate-950 p-4 rounded-lg border border-slate-800">
                  <p className="font-mono text-sm text-blue-400 mb-2">{addr.address}</p>
                  <p className="text-sm text-slate-300 mb-1">
                    <span className="text-slate-500">Label:</span> {addr.label}
                  </p>
                  <p className="text-sm text-slate-300 mb-1">
                    <span className="text-slate-500">Risk:</span> <span className={`font-semibold ${
                      addr.risk === 'Critical' ? 'text-red-400' :
                      addr.risk === 'High' ? 'text-orange-400' :
                      addr.risk === 'Medium' ? 'text-yellow-400' : 'text-green-400'
                    }`}>{addr.risk}</span>
                  </p>
                  {addr.fund_movement && (
                    <p className="text-xs text-slate-400 mt-2">{addr.fund_movement}</p>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Risk Assessment */}
        <div className="bg-slate-900/50 p-6 rounded-xl border border-slate-800">
          <h2 className="text-2xl font-semibold mb-4">Risk Assessment</h2>
          <div className="space-y-4">
            <div>
              <p className="text-sm text-slate-500 mb-1">Overall Risk Level</p>
              <p className={`text-2xl font-bold ${
                riskAssessment.overall_risk === 'Critical' ? 'text-red-400' :
                riskAssessment.overall_risk === 'High' ? 'text-orange-400' :
                riskAssessment.overall_risk === 'Medium' ? 'text-yellow-400' : 'text-green-400'
              }`}>
                {riskAssessment.overall_risk || "Unknown"}
              </p>
            </div>
            <div>
              <p className="text-sm text-slate-500 mb-2">Risk Factors</p>
              <ul className="space-y-1">
                {riskAssessment.risk_factors?.map((factor: string, idx: number) => (
                  <li key={idx} className="text-slate-300 flex items-start gap-2">
                    <AlertTriangle size={16} className="text-yellow-500 mt-0.5 flex-shrink-0" />
                    <span>{factor}</span>
                  </li>
                ))}
              </ul>
            </div>
            <div>
              <p className="text-sm text-slate-500 mb-1">Recovery Likelihood</p>
              <p className="text-slate-300">{riskAssessment.recovery_likelihood || "Unknown"}</p>
            </div>
          </div>
        </div>

        {/* Recommendations */}
        <div className="bg-slate-900/50 p-6 rounded-xl border border-slate-800">
          <h2 className="text-2xl font-semibold mb-4">Recommendations</h2>
          <ol className="space-y-3 list-decimal list-inside">
            {reportData.recommendations?.map((rec: string, idx: number) => (
              <li key={idx} className="text-slate-300 leading-relaxed">
                {rec}
              </li>
            ))}
          </ol>
        </div>

        {/* Detailed Analysis */}
        <div className="bg-slate-900/50 p-6 rounded-xl border border-slate-800">
          <h2 className="text-2xl font-semibold mb-4">Detailed Analysis</h2>
          <div className="prose prose-invert max-w-none">
            <div className="text-slate-300 leading-relaxed whitespace-pre-wrap">
              {report.human_readable_report || reportData.detailed_analysis || "No detailed analysis available."}
            </div>
          </div>
        </div>

        {/* Analysis Summary */}
        {report.analysis_summary && (
          <div className="bg-slate-900/50 p-6 rounded-xl border border-slate-800">
            <h2 className="text-2xl font-semibold mb-4">Analysis Summary</h2>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <div>
                <p className="text-xs text-slate-500 mb-1">Nodes Analyzed</p>
                <p className="text-xl font-mono">{report.analysis_summary.nodes_analyzed || 0}</p>
              </div>
              <div>
                <p className="text-xs text-slate-500 mb-1">Paths Analyzed</p>
                <p className="text-xl font-mono">{report.analysis_summary.paths_analyzed || 0}</p>
              </div>
              <div>
                <p className="text-xs text-slate-500 mb-1">High-Risk Addresses</p>
                <p className="text-xl font-mono text-red-400">{report.analysis_summary.high_risk_addresses || 0}</p>
              </div>
              <div>
                <p className="text-xs text-slate-500 mb-1">Suspicious Paths</p>
                <p className="text-xl font-mono text-orange-400">{report.analysis_summary.suspicious_paths || 0}</p>
              </div>
            </div>
          </div>
        )}
      </div>
    </main>
  );
}

