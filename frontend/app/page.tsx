"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Search, ShieldCheck, AlertTriangle, Activity, CheckCircle, ExternalLink, Filter, X } from "lucide-react";
import GraphViz from "./components/GraphViz";

export default function Home() {
  const router = useRouter();
  const [address, setAddress] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);
  const [loadingStage, setLoadingStage] = useState<string>("");
  
  // Transaction selection state
  const [transactions, setTransactions] = useState<any[]>([]);
  const [selectedHashes, setSelectedHashes] = useState<Set<string>>(new Set());
  const [showFilters, setShowFilters] = useState(false);
  const [filters, setFilters] = useState({
    minAmount: "",
    maxAmount: "",
    topN: "",
    contractOnly: false,
    includeIncoming: false,
    dateFrom: "",
    dateTo: ""
  });

  const handleFetchTransactions = async () => {
    setLoading(true);
    setError(null);
    setResult(null);
    setTransactions([]);
    setSelectedHashes(new Set());
    setLoadingStage("Validating address...");

    try {
      if (!address || address.trim().length === 0) {
        throw new Error("Please enter an address");
      }

      setLoadingStage("Fetching transactions...");
      
      const apiUrl = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';
      
      // Build request with filters
      const requestBody: any = {
        address: address.trim(),
        include_incoming: filters.includeIncoming || filters.dateFrom !== "" || filters.dateTo !== ""
      };
      
      if (filters.minAmount) {
        requestBody.min_value = parseFloat(filters.minAmount);
      }
      if (filters.maxAmount) {
        requestBody.max_value = parseFloat(filters.maxAmount);
      }
      
      const res = await fetch(`${apiUrl}/investigate/transactions`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(requestBody)
      });

      if (!res.ok) {
        const errorData = await res.json();
        throw new Error(errorData.detail || "Failed to fetch transactions");
      }

      const data = await res.json();
      let fetchedTransactions = data.transactions || [];
      
      // Apply top N filter if set (client-side for now)
      // Note: Server-side top_n would be better, but we'll do it here for UI responsiveness
      
      setTransactions(fetchedTransactions);
      setResult({ 
        address: data.address, 
        chain: data.chain, 
        tx_count: data.transaction_count,
        total_fetched: data.total_fetched || data.transaction_count
      });
      
    } catch (e: any) {
      console.error(e);
      setError(e.message || "Failed to fetch transactions.");
    } finally {
      setLoading(false);
      setLoadingStage("");
    }
  };

  const handleAnalyzeSelected = async () => {
    if (selectedHashes.size === 0) {
      setError("Please select at least one transaction to analyze");
      return;
    }

    setLoading(true);
    setError(null);
    setLoadingStage("Storing selected transactions...");

    try {
      const apiUrl = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';
      
      // Step 1: Select transactions
      const selectRes = await fetch(`${apiUrl}/investigate/select`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ 
          address: address.trim(),
          selected_hashes: Array.from(selectedHashes)
        })
      });

      if (!selectRes.ok) {
        const errorData = await selectRes.json();
        throw new Error(errorData.detail || "Failed to select transactions");
      }

      setLoadingStage("Building transaction graph...");
      const selectData = await selectRes.json();

      setLoadingStage("Running AI analysis...");
      
      // Step 2: Analyze
      const analyzeRes = await fetch(`${apiUrl}/investigate/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ address: address.trim() })
      });

      if (!analyzeRes.ok) {
        const errorData = await analyzeRes.json();
        throw new Error(errorData.detail || "Analysis failed");
      }

      // Redirect to report page
      router.push(`/report/${address.trim()}`);
      
    } catch (e: any) {
      console.error(e);
      setError(e.message || "Failed to analyze transactions.");
      setLoading(false);
      setLoadingStage("");
    }
  };

  const toggleTransaction = (hash: string) => {
    const newSelected = new Set(selectedHashes);
    if (newSelected.has(hash)) {
      newSelected.delete(hash);
    } else {
      newSelected.add(hash);
    }
    setSelectedHashes(newSelected);
  };

  const selectAll = () => {
    const filtered = getFilteredTransactions();
    setSelectedHashes(new Set(filtered.map(tx => tx.hash)));
  };

  const deselectAll = () => {
    setSelectedHashes(new Set());
  };

  const getFilteredTransactions = () => {
    let filtered = transactions.filter(tx => {
      if (filters.contractOnly && !tx.is_contract) return false;
      
      const value = parseFloat(tx.value || "0");
      if (filters.minAmount && value < parseFloat(filters.minAmount)) return false;
      if (filters.maxAmount && value > parseFloat(filters.maxAmount)) return false;
      
      // Date filtering would go here if timestamps are in proper format
      
      return true;
    });
    
    // Apply top N filter (sort by value descending)
    if (filters.topN) {
      const topN = parseInt(filters.topN);
      if (topN > 0) {
        filtered.sort((a, b) => {
          const valA = parseFloat(a.value || "0");
          const valB = parseFloat(b.value || "0");
          return valB - valA;  // Descending
        });
        filtered = filtered.slice(0, topN);
      }
    }
    
    return filtered;
  };

  const getExplorerUrl = (chain: string, txHash: string) => {
    const chainMap: Record<string, string> = {
      "Ethereum": `https://etherscan.io/tx/${txHash}`,
      "Base": `https://basescan.org/tx/${txHash}`,
      "Polygon": `https://polygonscan.com/tx/${txHash}`,
      "Arbitrum": `https://arbiscan.io/tx/${txHash}`,
      "Optimism": `https://optimistic.etherscan.io/tx/${txHash}`,
      "Solana": `https://solscan.io/tx/${txHash}`,
      "Internet Computer (ICP)": `https://dashboard.internetcomputer.org/transaction/${txHash}`,
    };
    return chainMap[chain] || `https://sepolia.basescan.org/tx/${txHash}`;
  };

  return (
    <main className="min-h-screen bg-slate-950 text-slate-100 p-8">
      <div className="max-w-6xl mx-auto space-y-8">

        {/* Header */}
        <div className="flex items-center justify-between border-b border-slate-800 pb-6">
          <div>
            <h1 className="text-3xl font-bold bg-gradient-to-r from-blue-400 to-purple-500 bg-clip-text text-transparent">
              BlockDawg
            </h1>
            <p className="text-slate-400 mt-1">AI-Powered Blockchain Forensics</p>
            <div className="mt-2 flex flex-wrap gap-4 text-sm">
              <a href="/live" className="text-teal-300 font-medium underline underline-offset-4 hover:text-teal-200">
                Live First-Responder &amp; Scout
              </a>
              <a href="/evidence" className="text-slate-300 underline underline-offset-4 hover:text-white">
                Offline Evidence Viewer
              </a>
            </div>
          </div>
          <div className="flex gap-4">
            <div className="flex items-center gap-2 px-4 py-2 bg-green-900/30 text-green-400 rounded-full text-sm border border-green-900">
              <ShieldCheck size={16} />
              <span>System Active</span>
            </div>
          </div>
        </div>

        {/* Search */}
        <div className="bg-slate-900/50 p-6 rounded-xl border border-slate-800">
          <label className="block text-sm font-medium text-slate-400 mb-2">
            Target Address (EVM, Solana, or ICP)
          </label>
          <div className="flex gap-4">
            <input
              type="text"
              value={address}
              onChange={(e) => setAddress(e.target.value)}
              placeholder="0x... (EVM) or Base58... (Solana/ICP)"
              className="flex-1 bg-slate-950 border border-slate-700 rounded-lg px-4 py-3 focus:ring-2 focus:ring-blue-500 outline-none transition"
              suppressHydrationWarning
              onKeyPress={(e) => {
                if (e.key === 'Enter' && !loading) {
                  handleFetchTransactions();
                }
              }}
            />
            <button
              onClick={handleFetchTransactions}
              disabled={loading}
              className="bg-blue-600 hover:bg-blue-500 text-white px-8 py-3 rounded-lg font-medium transition flex items-center gap-2 disabled:opacity-50"
            >
              {loading ? <Activity className="animate-spin" /> : <Search size={18} />}
              {loading ? "Fetching..." : "Fetch Transactions"}
            </button>
          </div>
          {loading && loadingStage && (
            <p className="mt-2 text-sm text-slate-400">{loadingStage}</p>
          )}
        </div>

        {/* Error Display */}
        {error && (
          <div className="bg-red-900/20 border border-red-900 p-4 rounded-lg">
            <p className="text-red-400 flex items-center gap-2">
              <AlertTriangle size={18} />
              {error}
            </p>
          </div>
        )}

        {/* Transaction Selection */}
        {transactions.length > 0 && (
          <div className="bg-slate-900/50 p-6 rounded-xl border border-slate-800">
            <div className="flex items-center justify-between mb-4">
              <div>
                <h3 className="text-lg font-semibold">Select Transactions to Analyze</h3>
                <p className="text-sm text-slate-400 mt-1">
                  {selectedHashes.size} of {getFilteredTransactions().length} transactions selected
                  {result?.total_fetched && result.total_fetched > getFilteredTransactions().length && (
                    <span className="ml-2 text-xs">({result.total_fetched} total fetched)</span>
                  )}
                </p>
              </div>
              <div className="flex gap-2">
                <button
                  onClick={() => setShowFilters(!showFilters)}
                  className="px-4 py-2 bg-slate-800 hover:bg-slate-700 rounded-lg flex items-center gap-2 text-sm"
                >
                  <Filter size={16} />
                  Filters
                </button>
                <button
                  onClick={selectAll}
                  className="px-4 py-2 bg-slate-800 hover:bg-slate-700 rounded-lg text-sm"
                >
                  Select All
                </button>
                <button
                  onClick={deselectAll}
                  className="px-4 py-2 bg-slate-800 hover:bg-slate-700 rounded-lg text-sm"
                >
                  Clear
                </button>
                <button
                  onClick={handleAnalyzeSelected}
                  disabled={selectedHashes.size === 0 || loading}
                  className="px-6 py-2 bg-green-600 hover:bg-green-500 rounded-lg font-medium flex items-center gap-2 disabled:opacity-50"
                >
                  {loading ? <Activity className="animate-spin" size={16} /> : <CheckCircle size={16} />}
                  Analyze Selected
                </button>
              </div>
            </div>

            {/* Filters */}
            {showFilters && (
              <div className="mb-4 p-4 bg-slate-950 rounded-lg border border-slate-800 grid grid-cols-2 md:grid-cols-5 gap-4">
                <div>
                  <label className="text-xs text-slate-500 mb-1 block">Min Amount (ETH)</label>
                  <input
                    type="number"
                    step="0.0001"
                    value={filters.minAmount}
                    onChange={(e) => setFilters({...filters, minAmount: e.target.value})}
                    placeholder="0"
                    className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-sm"
                  />
                </div>
                <div>
                  <label className="text-xs text-slate-500 mb-1 block">Max Amount (ETH)</label>
                  <input
                    type="number"
                    step="0.0001"
                    value={filters.maxAmount}
                    onChange={(e) => setFilters({...filters, maxAmount: e.target.value})}
                    placeholder="∞"
                    className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-sm"
                  />
                </div>
                <div>
                  <label className="text-xs text-slate-500 mb-1 block">Top N by Value</label>
                  <input
                    type="number"
                    value={filters.topN}
                    onChange={(e) => setFilters({...filters, topN: e.target.value})}
                    placeholder="All"
                    className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-sm"
                  />
                </div>
                <div className="flex items-end">
                  <label className="flex items-center gap-2 text-sm text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={filters.contractOnly}
                      onChange={(e) => setFilters({...filters, contractOnly: e.target.checked})}
                      className="rounded"
                    />
                    Contract Only
                  </label>
                </div>
                <div className="flex items-end">
                  <label className="flex items-center gap-2 text-sm text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={filters.includeIncoming}
                      onChange={(e) => setFilters({...filters, includeIncoming: e.target.checked})}
                      className="rounded"
                    />
                    Include Incoming
                  </label>
                </div>
                <div className="col-span-5 flex justify-end">
                  <button
                    onClick={() => setFilters({ minAmount: "", maxAmount: "", topN: "", contractOnly: false, includeIncoming: false, dateFrom: "", dateTo: "" })}
                    className="text-xs text-slate-400 hover:text-slate-200 px-3 py-1 bg-slate-800 rounded"
                  >
                    Clear All Filters
                  </button>
                </div>
              </div>
            )}

            {/* Transaction List */}
            <div className="max-h-96 overflow-y-auto space-y-2">
              {getFilteredTransactions().map((tx, idx) => (
                <div
                  key={tx.hash}
                  className={`p-3 rounded-lg border cursor-pointer transition ${
                    selectedHashes.has(tx.hash)
                      ? "bg-blue-900/30 border-blue-700"
                      : "bg-slate-950 border-slate-800 hover:border-slate-700"
                  }`}
                  onClick={() => toggleTransaction(tx.hash)}
                >
                  <div className="flex items-start gap-3">
                    <input
                      type="checkbox"
                      checked={selectedHashes.has(tx.hash)}
                      onChange={() => toggleTransaction(tx.hash)}
                      className="mt-1"
                      onClick={(e) => e.stopPropagation()}
                    />
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 mb-1">
                        <span className="text-xs text-slate-500 font-mono">#{idx + 1}</span>
                        {tx.is_contract && (
                          <span className="text-xs px-2 py-0.5 bg-purple-900/30 text-purple-400 rounded">Contract</span>
                        )}
                        <span className="text-xs text-slate-500">{tx.chain}</span>
                      </div>
                      <p className="text-sm font-mono text-slate-300 mb-1">
                        {tx.from?.slice(0, 10)}... → {tx.to?.slice(0, 10)}...
                      </p>
                      <div className="flex items-center gap-4 text-xs text-slate-400">
                        <span>Amount: <span className="text-slate-300">{tx.value} {tx.asset}</span></span>
                        <span className="font-mono">{tx.hash?.slice(0, 16)}...</span>
                      </div>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Legacy Results (for backward compatibility) */}
        {result && !transactions.length && (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">

            {/* Left Col: Stats & Report */}
            <div className="lg:col-span-1 space-y-6">
              <div className="bg-slate-900/50 p-6 rounded-xl border border-slate-800">
                <h3 className="text-lg font-semibold mb-4 flex items-center gap-2">
                  <AlertTriangle size={18} className="text-yellow-500" />
                  Risk Analysis
                </h3>
                <div className="space-y-4">
                  {result.chain && (
                    <div>
                      <p className="text-xs text-slate-500 uppercase tracking-wider">Blockchain</p>
                      <p className="text-lg font-mono text-blue-400">{result.chain}</p>
                    </div>
                  )}
                  <div>
                    <p className="text-xs text-slate-500 uppercase tracking-wider">Cluster Label</p>
                    <p className="text-xl font-mono text-red-400">{result.cluster_label}</p>
                  </div>
                  <div>
                    <p className="text-xs text-slate-500 uppercase tracking-wider">Transaction Count</p>
                    <p className="text-xl font-mono">{result.tx_count}</p>
                  </div>
                  {result.verification_tx && (
                    <div>
                      <p className="text-xs text-slate-500 uppercase tracking-wider mb-2">Blockchain Verified</p>
                      <a
                        href={getExplorerUrl(result.chain || "Base", result.verification_tx)}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="flex items-center gap-2 text-green-400 hover:text-green-300 text-sm"
                      >
                        <CheckCircle size={16} />
                        View on Explorer
                        <ExternalLink size={14} />
                      </a>
                    </div>
                  )}
                </div>
              </div>

              <div className="bg-slate-900/50 p-6 rounded-xl border border-slate-800">
                <h3 className="text-lg font-semibold mb-4">AI Investigator Report</h3>
                <p className="text-slate-300 text-sm leading-relaxed">
                  {result.final_report}
                </p>
              </div>
            </div>

            {/* Right Col: Graph */}
            <div className="lg:col-span-2 space-y-6">
              <div className="bg-slate-900/50 p-6 rounded-xl border border-slate-800 h-full">
                <h3 className="text-lg font-semibold mb-4">Transaction Graph</h3>
                <GraphViz data={result.graph_data} />
                <div className="mt-4 p-4 bg-slate-950 rounded-lg border border-slate-800">
                  <p className="text-xs text-slate-500 font-mono">
                    Trace Analysis: {result.trace_analysis}
                  </p>
                </div>
              </div>
            </div>

          </div>
        )}
      </div>
    </main>
  );
}
