import React, { useCallback, useEffect, useState } from 'react';
import { apiJSON, apiText, setCSRFToken } from './api';
import {
  ApprovalItem,
  AssetRecord,
  BOLAAuditRow,
  BOLAVerdict,
  FindingCaseDetail,
  ForgeReplayResult,
  ForgeRunRow,
  HealthPosture,
  KillChain,
  LogicHypothesis,
  OASTProbe,
  OperationGraphBundle,
  OperationRecord,
  PersonaRecord,
  Principal,
  ScopeRule,
  TelemetryEvent,
  TrafficSummaryItem,
  WhiteboxFusionReport,
  WhiteboxScanRow,
  WorkerTraceStep,
  WorkspaceSummary
} from './types';
import { DualGraphCanvas } from './components/DualGraphCanvas';
import { ApprovalModal } from './components/ApprovalModal';
import { CommandPalette, PaletteCommand } from './components/CommandPalette';
import { SandboxCLI } from './components/SandboxCLI';
import {
  AtreyuCrest,
  IconChain,
  IconCode,
  IconForge,
  IconPersonas,
  IconSearch,
  IconShield,
  IconSpark,
  IconStream,
  IconStudio,
  IconSurface,
  IconTerminal,
  IconTopology
} from './components/Icons';

type NavTab =
  | 'workbench'
  | 'assets'
  | 'forge'
  | 'authtwin'
  | 'chains'
  | 'whitebox'
  | 'cli'
  | 'approvals'
  | 'traffic'
  | 'models';
type InspectorTab = 'sse' | 'traces' | 'http' | 'minigraph';

const DEFAULT_WHITEBOX_SAMPLE = `// Sample Express / Node Controller (or upload .go, .py, .ts, .java, .cs)
app.get('/rest/products/search', (req, res) => {
  const q = req.query.q;
  db.query("SELECT * FROM Products WHERE name LIKE '%" + q + "%'");
});

app.post('/rest/admin/Configuration', requireAdminRole, updateConfig);
`;

export const App: React.FC = () => {
  const [health, setHealth] = useState<HealthPosture | null>(null);
  const [principal, setPrincipal] = useState<Principal | null>(null);
  const [authChecked, setAuthChecked] = useState(false);

  const [bsToken, setBsToken] = useState('');
  const [username, setUsername] = useState('commander');
  const [password, setPassword] = useState('');
  const [authError, setAuthError] = useState('');

  const [nav, setNav] = useState<NavTab>('workbench');
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>('sse');
  const [fullGraph, setFullGraph] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [pwModalOpen, setPwModalOpen] = useState(false);
  const [curPw, setCurPw] = useState('');
  const [newPw, setNewPw] = useState('');
  const [pwMsg, setPwMsg] = useState('');
  const [statusBanner, setStatusBanner] = useState('');

  // Core Domain State
  const [workspaces, setWorkspaces] = useState<WorkspaceSummary[]>([]);
  const [activeWsId, setActiveWsId] = useState('');
  const [operations, setOperations] = useState<OperationRecord[]>([]);
  const [activeOpId, setActiveOpId] = useState('');
  const [graphBundle, setGraphBundle] = useState<OperationGraphBundle | null>(null);
  const [cases, setCases] = useState<FindingCaseDetail[]>([]);
  const [assets, setAssets] = useState<AssetRecord[]>([]);
  const [scopeRules, setScopeRules] = useState<ScopeRule[]>([]);
  const [approvals, setApprovals] = useState<ApprovalItem[]>([]);
  const [activeApprovalId, setActiveApprovalId] = useState<string | null>(null);
  const [traffic, setTraffic] = useState<TrafficSummaryItem[]>([]);
  const [selectedExchange, setSelectedExchange] = useState<{ raw_request: string; raw_response: string; response_hex: string } | null>(null);
  const [selectedTraces, setSelectedTraces] = useState<WorkerTraceStep[]>([]);
  const [sseEvents, setSseEvents] = useState<TelemetryEvent[]>([]);
  const [llmProfiles, setLlmProfiles] = useState<Array<Record<string, unknown>>>([]);
  const [mintedExtToken, setMintedExtToken] = useState('');

  // v2.0 Offensive Suite State
  const [personas, setPersonas] = useState<PersonaRecord[]>([]);
  const [bolaAudits, setBolaAudits] = useState<BOLAAuditRow[]>([]);
  const [lastBolaVerdict, setLastBolaVerdict] = useState<BOLAVerdict | null>(null);
  const [oastProbes, setOastProbes] = useState<OASTProbe[]>([]);
  const [killChains, setKillChains] = useState<KillChain[]>([]);
  const [hypotheses, setHypotheses] = useState<LogicHypothesis[]>([]);
  const [forgeRuns, setForgeRuns] = useState<ForgeRunRow[]>([]);
  const [forgeResult, setForgeResult] = useState<ForgeReplayResult | null>(null);
  const [forgePromoteMsg, setForgePromoteMsg] = useState('');
  const [forgePromoteErr, setForgePromoteErr] = useState('');
  const [whiteboxScans, setWhiteboxScans] = useState<WhiteboxScanRow[]>([]);
  const [whiteboxReport, setWhiteboxReport] = useState<WhiteboxFusionReport | null>(null);

  // Forms State
  const [newOpName, setNewOpName] = useState('Juice Shop v2 Assessment');
  const [newOpGoal, setNewOpGoal] = useState('Map reachable APIs on http://host.docker.internal:3000, fuse source routes, and verify BOLA & kill-chains.');
  const [newOpNoise, setNewOpNoise] = useState('quiet');
  const [coPilotInput, setCoPilotInput] = useState('/btw Summarize surface coverage, BOLA status, and kill-chains');
  const [coPilotReply, setCoPilotReply] = useState('');

  const [newScopeEffect, setNewScopeEffect] = useState<'allow' | 'deny'>('allow');
  const [newScopeKind, setNewScopeKind] = useState<'host_port' | 'domain' | 'wildcard' | 'cidr'>('host_port');
  const [newScopePattern, setNewScopePattern] = useState('host.docker.internal:3000');
  const [ingestFormat, setIngestFormat] = useState('pd_jsonl');
  const [ingestPayload, setIngestPayload] = useState('');
  const [visionHint, setVisionHint] = useState('Extract internal API hosts and routes visible in diagram');

  // Packet Forge Form
  const [forgeMethod, setForgeMethod] = useState('GET');
  const [forgeUrl, setForgeUrl] = useState('http://host.docker.internal:3000/rest/products/search?q=apple');
  const [forgeHeadersJson, setForgeHeadersJson] = useState('{\n  "Accept": "application/json"\n}');
  const [forgeBody, setForgeBody] = useState('');
  const [forgeBaselineId, setForgeBaselineId] = useState('');

  // Auth-Twin & EchoPost Form
  const [personaName, setPersonaName] = useState('Admin');
  const [personaTier, setPersonaTier] = useState<'high' | 'low' | 'anonymous'>('high');
  const [personaHeadersJson, setPersonaHeadersJson] = useState('{\n  "Authorization": "Bearer admin-token"\n}');
  const [bolaUrl, setBolaUrl] = useState('http://host.docker.internal:3000/rest/products/search?q=apple');
  const [bolaHighId, setBolaHighId] = useState('');
  const [bolaLowId, setBolaLowId] = useState('');
  const [oastLabel, setOastLabel] = useState('Blind-SSRF-Probe');

  // Source Fusion Form
  const [wbOrigin, setWbOrigin] = useState('http://host.docker.internal:3000');
  const [wbFilename, setWbFilename] = useState('searchController.js');
  const [wbContent, setWbContent] = useState(DEFAULT_WHITEBOX_SAMPLE);

  // Intelligence Model Form
  const [llmName, setLlmName] = useState('OpenAI Frontier o3');
  const [llmProv, setLlmProv] = useState('openai');
  const [llmModel, setLlmModel] = useState('o3-mini');
  const [llmUrl, setLlmUrl] = useState('https://api.openai.com/v1/responses');
  const [llmKey, setLlmKey] = useState('');
  const [llmPinLocal, setLlmPinLocal] = useState(false);

  const loadHealth = useCallback(async () => {
    try {
      const h = await apiJSON<HealthPosture>('/api/v1/health');
      setHealth(h);
    } catch {
      // transient poll error ignored
    }
  }, []);

  const refreshWorkspaceData = useCallback(async (wsId: string, opId: string) => {
    if (!wsId) return;
    try {
      const [
        opsRes, casesRes, assetsRes, scopeRes, appRes, trRes, profRes,
        perRes, bolaRes, oastRes, chainRes, hypRes, frunRes, wbRes
      ] = await Promise.all([
        apiJSON<{ operations: OperationRecord[] }>(`/api/v1/operations?workspace_id=${wsId}`),
        apiJSON<{ cases: FindingCaseDetail[] }>(`/api/v1/workspaces/${wsId}/cases`),
        apiJSON<{ assets: AssetRecord[] }>(`/api/v1/workspaces/${wsId}/assets`),
        apiJSON<{ scope_rules: ScopeRule[] }>(`/api/v1/workspaces/${wsId}/scope`),
        apiJSON<{ approvals: ApprovalItem[] }>('/api/v1/approvals'),
        apiJSON<{ traffic: TrafficSummaryItem[] }>('/api/v1/traffic'),
        apiJSON<{ profiles: Array<Record<string, unknown>> }>('/api/v1/llm/profiles'),
        apiJSON<{ personas: PersonaRecord[] }>(`/api/v1/workspaces/${wsId}/personas`),
        apiJSON<{ audits: BOLAAuditRow[] }>(`/api/v1/workspaces/${wsId}/bola/audits`),
        apiJSON<{ probes: OASTProbe[] }>(`/api/v1/workspaces/${wsId}/oast/probes`),
        apiJSON<{ chains: KillChain[] }>(`/api/v1/workspaces/${wsId}/chains`),
        apiJSON<{ hypotheses: LogicHypothesis[] }>(`/api/v1/workspaces/${wsId}/hypotheses`),
        apiJSON<{ runs: ForgeRunRow[] }>(`/api/v1/workspaces/${wsId}/forge/runs`),
        apiJSON<{ scans: WhiteboxScanRow[] }>(`/api/v1/workspaces/${wsId}/whitebox/scans`)
      ]);

      const opList = opsRes.operations || [];
      setOperations(opList);
      setCases(casesRes.cases || []);
      setAssets(assetsRes.assets || []);
      setScopeRules(scopeRes.scope_rules || []);
      setApprovals(appRes.approvals || []);
      setTraffic(trRes.traffic || []);
      setLlmProfiles(profRes.profiles || []);

      const pList = perRes.personas || [];
      setPersonas(pList);
      if (pList.length > 0 && !bolaHighId) {
        setBolaHighId(pList[0].id);
      }
      setBolaAudits(bolaRes.audits || []);
      setOastProbes(oastRes.probes || []);
      setKillChains(chainRes.chains || []);
      setHypotheses(hypRes.hypotheses || []);
      setForgeRuns(frunRes.runs || []);
      setWhiteboxScans(wbRes.scans || []);

      const validOp = opList.some((o) => o.id === opId) ? opId : '';
      const targetOp = validOp || (opList.length > 0 ? opList[0].id : '');
      if (!targetOp) {
        setActiveOpId('');
        setGraphBundle(null);
      } else {
        if (targetOp !== opId) setActiveOpId(targetOp);
        const gb = await apiJSON<OperationGraphBundle>(`/api/v1/operations/${targetOp}/graph`);
        setGraphBundle(gb);
      }
    } catch (e) {
      setStatusBanner((e as Error).message);
    }
  }, [bolaHighId]);

  useEffect(() => {
    (async () => {
      await loadHealth();
      try {
        const me = await apiJSON<{ principal: Principal; csrf_token?: string }>('/api/v1/auth/me');
        if (me.csrf_token) setCSRFToken(me.csrf_token);
        setPrincipal(me.principal);
        const ws = await apiJSON<{ workspaces: WorkspaceSummary[] }>('/api/v1/workspaces');
        const list = ws.workspaces || [];
        setWorkspaces(list);
        if (list.length > 0) {
          setActiveWsId(list[0].id);
          await refreshWorkspaceData(list[0].id, '');
        }
      } catch {
        // Unauthenticated
      } finally {
        setAuthChecked(true);
      }
    })();
  }, [loadHealth, refreshWorkspaceData]);

  useEffect(() => {
    const t = setInterval(() => {
      loadHealth();
      if (principal && activeWsId) {
        refreshWorkspaceData(activeWsId, activeOpId);
      }
    }, 8000);
    return () => clearInterval(t);
  }, [principal, activeWsId, activeOpId, loadHealth, refreshWorkspaceData]);

  useEffect(() => {
    if (!principal) return;
    const es = new EventSource('/api/v1/events/stream');
    const pushFrame = (ev: MessageEvent) => {
      try {
        const parsed = JSON.parse(ev.data) as TelemetryEvent;
        setSseEvents((prev) => [parsed, ...prev].slice(0, 80));
      } catch {
        // keepalive ignored
      }
    };
    es.onmessage = pushFrame;
    [
      'OPERATION_CREATED', 'OPERATION_STARTED', 'OPERATION_STOPPED', 'OPERATION_COMPLETED',
      'WORKER_CLAIMED_INTENT', 'WORKER_STEERED', 'SCOPE_UPDATED', 'GUARD_PENDING_APPROVAL',
      'GUARD_EXECUTED', 'GUARD_DENIED', 'APPROVAL_DECIDED', 'RECON_INGESTED',
      'EXTENSION_TRAFFIC_CAPTURED', 'PASSIVE_RECON_COMPLETED', 'BOLA_VULNERABILITY_CONFIRMED',
      'OAST_CALLBACK_VERIFIED', 'KILL_CHAINS_SYNTHESIZED', 'HYPOTHESES_GENERATED',
      'PACKET_FORGE_REPLAYED', 'WHITEBOX_FUSION_COMPLETED', 'CONCURRENCY_CHECK_COMPLETED'
    ].forEach((evt) => es.addEventListener(evt, pushFrame as EventListener));
    return () => es.close();
  }, [principal]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((p) => !p);
        return;
      }
      const tag = (e.target as HTMLElement)?.tagName?.toLowerCase();
      if (tag === 'input' || tag === 'textarea' || tag === 'select') return;
      if (e.key.toLowerCase() === 'g' && principal) {
        setFullGraph((f) => !f);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [principal]);

  const handleBootstrap = async () => {
    setAuthError('');
    try {
      await apiJSON('/api/v1/auth/bootstrap', {
        method: 'POST',
        body: JSON.stringify({ bootstrap_token: bsToken, username, password })
      });
      await loadHealth();
      await handleLogin();
    } catch (e) {
      setAuthError((e as Error).message);
    }
  };

  const handleLogin = async () => {
    setAuthError('');
    try {
      const res = await apiJSON<{ principal: Principal; csrf_token: string }>('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username, password })
      });
      setCSRFToken(res.csrf_token);
      setPrincipal(res.principal);
      const ws = await apiJSON<{ workspaces: WorkspaceSummary[] }>('/api/v1/workspaces');
      const list = ws.workspaces || [];
      setWorkspaces(list);
      if (list.length > 0) {
        setActiveWsId(list[0].id);
        await refreshWorkspaceData(list[0].id, '');
      }
    } catch (e) {
      setAuthError((e as Error).message);
    }
  };

  const handleLogout = async () => {
    try { await apiJSON('/api/v1/auth/logout', { method: 'POST' }); } catch {}
    setCSRFToken('');
    setPrincipal(null);
  };

  const handleCreateOp = async () => {
    if (!activeWsId) return;
    try {
      const res = await apiJSON<{ operation: OperationRecord }>('/api/v1/operations', {
        method: 'POST',
        body: JSON.stringify({
          workspace_id: activeWsId,
          name: newOpName,
          goal_prompt: newOpGoal,
          noise_profile: newOpNoise,
          max_workers: 2
        })
      });
      setActiveOpId(res.operation.id);
      setStatusBanner(`Created "${res.operation.name}"`);
      await refreshWorkspaceData(activeWsId, res.operation.id);
    } catch (e) {
      setStatusBanner((e as Error).message);
    }
  };

  const handleOpPower = async (action: 'start' | 'pause') => {
    if (!activeOpId) return;
    try {
      await apiJSON(`/api/v1/operations/${activeOpId}/${action}`, { method: 'POST' });
      setStatusBanner(action === 'start' ? 'Swarm active' : 'Swarm paused');
      await refreshWorkspaceData(activeWsId, activeOpId);
    } catch (e) {
      setStatusBanner((e as Error).message);
    }
  };

  const handleClusterCases = async () => {
    if (!activeWsId) return;
    try {
      await apiJSON(`/api/v1/workspaces/${activeWsId}/cases/cluster`, { method: 'POST' });
      setStatusBanner('Findings grouped by root cause');
      await refreshWorkspaceData(activeWsId, activeOpId);
    } catch (e) {
      setStatusBanner((e as Error).message);
    }
  };

  const handleDownloadText = async (path: string, filename: string, mime: string) => {
    try {
      const raw = await apiText(path);
      const blob = new Blob([raw], { type: mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
      setStatusBanner(`Downloaded ${filename}`);
    } catch (e) {
      setStatusBanner((e as Error).message);
    }
  };

  const handleSynthesizeChains = async () => {
    if (!activeWsId) return;
    try {
      await apiJSON(`/api/v1/workspaces/${activeWsId}/chains/synthesize`, {
        method: 'POST',
        body: JSON.stringify({ operation_id: activeOpId })
      });
      await apiJSON(`/api/v1/workspaces/${activeWsId}/hypotheses/generate`, {
        method: 'POST',
        body: JSON.stringify({ operation_id: activeOpId })
      });
      setStatusBanner('Synthesized MITRE ATT&CK kill-chains & logic hypotheses');
      await refreshWorkspaceData(activeWsId, activeOpId);
    } catch (e) {
      setStatusBanner((e as Error).message);
    }
  };

  const handleForgeReplay = async () => {
    if (!activeWsId) return;
    setForgePromoteMsg('');
    setForgePromoteErr('');
    try {
      let parsedHeaders: Record<string, string> = {};
      if (forgeHeadersJson.trim()) {
        parsedHeaders = JSON.parse(forgeHeadersJson) as Record<string, string>;
      }
      const res = await apiJSON<ForgeReplayResult>(`/api/v1/workspaces/${activeWsId}/forge/replay`, {
        method: 'POST',
        body: JSON.stringify({
          operation_id: activeOpId,
          baseline_traffic_id: forgeBaselineId,
          target_url: forgeUrl,
          method: forgeMethod,
          headers: parsedHeaders,
          body: forgeBody
        })
      });
      setForgeResult(res);
      setStatusBanner(`Replayed ${res.method} -> HTTP ${res.replay_status} (${res.replay_ms} ms)`);
      await refreshWorkspaceData(activeWsId, activeOpId);
    } catch (e) {
      const msg = (e as Error).message;
      setForgePromoteErr(msg);
      setStatusBanner(msg);
    }
  };

  const handleForgeConcurrencyQueue = async () => {
    if (!activeWsId) return;
    setForgePromoteMsg('');
    setForgePromoteErr('');
    try {
      let parsedHeaders: Record<string, string> = {};
      if (forgeHeadersJson.trim()) {
        parsedHeaders = JSON.parse(forgeHeadersJson) as Record<string, string>;
      }
      const res = await apiJSON<{ approval_request_id: string }>(`/api/v1/workspaces/${activeWsId}/forge/concurrency/queue`, {
        method: 'POST',
        body: JSON.stringify({
          operation_id: activeOpId,
          target_url: forgeUrl,
          method: forgeMethod,
          headers: parsedHeaders,
          body: forgeBody,
          count: 4
        })
      });
      setForgePromoteMsg(`Queued 4x Race Check into Review Gate (${res.approval_request_id.slice(0, 8)}).`);
      setStatusBanner(`Queued concurrency burst into Review Gate (${res.approval_request_id.slice(0, 8)})`);
      await refreshWorkspaceData(activeWsId, activeOpId);
    } catch (e) {
      const msg = (e as Error).message;
      setForgePromoteErr(msg);
      setStatusBanner(msg);
    }
  };

  const handlePromoteForgeDiff = async () => {
    if (!activeWsId || !forgeResult?.forge_run_id) return;
    setForgePromoteMsg('');
    setForgePromoteErr('');
    try {
      await apiJSON(`/api/v1/workspaces/${activeWsId}/forge/runs/${forgeResult.forge_run_id}/promote`, {
        method: 'POST',
        body: JSON.stringify({
          title: `Packet Forge Verified Anomaly on ${forgeResult.method} ${forgeResult.target_url}`,
          severity: 'high',
          notes: 'Promoted by operator from Packet Forge differential inspector.'
        })
      });
      setForgePromoteMsg('Promoted to Finding -- open Command Studio and click Group to view Case.');
      setStatusBanner('Promoted Packet Forge replay to verified Finding');
      await refreshWorkspaceData(activeWsId, activeOpId);
    } catch (e) {
      const msg = (e as Error).message;
      setForgePromoteErr(`Promote failed: ${msg}`);
      setStatusBanner(msg);
    }
  };

  const handleWhiteboxAnalyze = async (filesPayload: Array<{ filename: string; content: string }>) => {
    if (!activeWsId || filesPayload.length === 0) return;
    try {
      const rep = await apiJSON<WhiteboxFusionReport>(`/api/v1/workspaces/${activeWsId}/whitebox/analyze`, {
        method: 'POST',
        body: JSON.stringify({
          operation_id: activeOpId,
          base_origin: wbOrigin,
          files: filesPayload
        })
      });
      setWhiteboxReport(rep);
      setStatusBanner(`Fused ${rep.fused_asset_count} routes & flagged ${rep.sinks?.length || 0} SAST sinks`);
      await refreshWorkspaceData(activeWsId, activeOpId);
    } catch (e) {
      setStatusBanner((e as Error).message);
    }
  };

  const handleWhiteboxFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const fileList = e.target.files;
    if (!fileList || fileList.length === 0) return;
    const loaded: Array<{ filename: string; content: string }> = [];
    for (let idx = 0; idx < fileList.length; idx++) {
      const f = fileList[idx];
      const text = await f.text();
      loaded.push({ filename: f.name, content: text });
    }
    await handleWhiteboxAnalyze(loaded);
  };

  const handleVisionUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file || !activeWsId) return;
    const reader = new FileReader();
    reader.onload = async () => {
      try {
        const dataUri = String(reader.result || '');
        const res = await apiJSON<{ accepted_endpoints: string[]; skipped_out_of_scope: string[] }>(
          `/api/v1/workspaces/${activeWsId}/vision/extract`,
          {
            method: 'POST',
            body: JSON.stringify({
              operation_id: activeOpId,
              image_data_uri: dataUri,
              context_hint: visionHint
            })
          }
        );
        setStatusBanner(`Vision indexed ${res.accepted_endpoints?.length || 0} in-scope routes`);
        await refreshWorkspaceData(activeWsId, activeOpId);
      } catch (err) {
        setStatusBanner((err as Error).message);
      }
    };
    reader.readAsDataURL(file);
  };

  const handleCoPilotSend = async () => {
    if (!activeOpId || !coPilotInput.trim()) return;
    try {
      const res = await apiJSON<{ reply: string; read_only_btw: boolean }>(
        `/api/v1/operations/${activeOpId}/chat`,
        { method: 'POST', body: JSON.stringify({ prompt: coPilotInput }) }
      );
      setCoPilotReply(`${res.read_only_btw ? 'Side Note · ' : ''}${res.reply}`);
      await refreshWorkspaceData(activeWsId, activeOpId);
    } catch (e) {
      setCoPilotReply((e as Error).message);
    }
  };

  const inspectExchange = async (t: TrafficSummaryItem) => {
    try {
      const d = await apiJSON<{ raw_request: string; raw_response: string; response_hex: string }>(
        `/api/v1/traffic/${t.id}/exchange`
      );
      setSelectedExchange(d);
      setForgeBaselineId(t.id);
      setForgeMethod(t.method);
      setForgeUrl(`${t.origin}:${t.port}${t.path}`);
      setInspectorTab('http');
    } catch (e) {
      setStatusBanner((e as Error).message);
    }
  };

  const inspectWorkerRun = async (runId: string) => {
    try {
      const d = await apiJSON<{ traces: WorkerTraceStep[] }>(`/api/v1/runs/${runId}/traces`);
      setSelectedTraces(d.traces || []);
      setInspectorTab('traces');
    } catch (e) {
      setStatusBanner((e as Error).message);
    }
  };

  const pendingApprovals = approvals.filter((a) => a.status === 'pending');

  const commands: PaletteCommand[] = [
    { id: 'graph', label: 'Open Constellation Topology Canvas', shortcut: 'G', run: () => setFullGraph((f) => !f) },
    { id: 'wb', label: 'Go to Command Studio', run: () => { setFullGraph(false); setNav('workbench'); } },
    { id: 'forge', label: 'Open Packet Forge HTTP Repeater & Differ', run: () => { setFullGraph(false); setNav('forge'); } },
    { id: 'cli', label: 'Open Guarded Sandbox CLI (Linux & PowerShell)', run: () => { setFullGraph(false); setNav('cli'); } },
    { id: 'authtwin', label: 'Open Auth-Twin BOLA Matrix & EchoPost OAST', run: () => { setFullGraph(false); setNav('authtwin'); } },
    { id: 'chains', label: 'Synthesize MITRE ATT&CK Kill-Chains & Hypotheses', run: () => { setFullGraph(false); setNav('chains'); handleSynthesizeChains(); } },
    { id: 'whitebox', label: 'Open Hybrid Source-to-Surface SAST + DAST Fusion', run: () => { setFullGraph(false); setNav('whitebox'); } },
    { id: 'sarif', label: 'Download SARIF 2.1 Report', run: () => handleDownloadText(`/api/v1/workspaces/${activeWsId}/reports/export?format=sarif`, 'atreyu-report.sarif.json', 'application/sarif+json') },
    { id: 'ps1', label: 'Download Developer Regression Suite (verify-fix.ps1)', run: () => handleDownloadText(`/api/v1/workspaces/${activeWsId}/regression?format=ps1`, 'verify-fix.ps1', 'text/plain') }
  ];

  if (!authChecked) {
    return <div className="signin-stage"><div className="subtle-text">Initializing Atreyu v2.0 Studio...</div></div>;
  }

  if (!principal) {
    const needsBootstrap = health && !health.bootstrapped;
    return (
      <div className="signin-stage">
        <div className="signin-card">
          <div className="signin-header">
            <AtreyuCrest size={38} />
            <div className="brand-wordmark">Atreyu</div>
            <div className="subtle-text">
              {needsBootstrap ? 'Seal your workspace to begin' : 'Sign in to Autonomous Security Studio v2.0'}
            </div>
          </div>

          {authError && <div className="capsule capsule-rose">{authError}</div>}

          {needsBootstrap && (
            <>
              <label className="luxe-label">Bootstrap Token</label>
              <input
                type="password"
                className="luxe-input"
                value={bsToken}
                onChange={(e) => setBsToken(e.target.value)}
                placeholder="From .env file"
              />
            </>
          )}

          <label className="luxe-label">Username</label>
          <input className="luxe-input" value={username} onChange={(e) => setUsername(e.target.value)} />

          <label className="luxe-label">Passphrase</label>
          <input
            type="password"
            className="luxe-input"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="Enter passphrase"
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                needsBootstrap ? handleBootstrap() : handleLogin();
              }
            }}
          />

          <button
            className="btn btn-platinum full-width-btn"
            onClick={needsBootstrap ? handleBootstrap : handleLogin}
          >
            {needsBootstrap ? 'Initialize Studio' : 'Sign In'}
          </button>
        </div>
      </div>
    );
  }

  const activeOp = graphBundle?.operation;
  const tokPct = activeOp && activeOp.budget_tokens_max > 0
    ? Math.min(100, Math.round((activeOp.budget_tokens_used / activeOp.budget_tokens_max) * 100))
    : 0;

  return (
    <div className="studio-shell">
      <header className="glass-topbar">
        <div className="brand-suite">
          <div className="brand-identity">
            <AtreyuCrest size={26} />
            <span className="brand-wordmark">Atreyu</span>
          </div>

          <select
            className="capsule-select"
            value={activeWsId}
            onChange={(e) => {
              setActiveWsId(e.target.value);
              refreshWorkspaceData(e.target.value, '');
            }}
          >
            {workspaces.map((w) => (
              <option key={w.id} value={w.id}>{w.name}</option>
            ))}
          </select>

          <select
            className="capsule-select"
            value={activeOpId}
            onChange={(e) => {
              setActiveOpId(e.target.value);
              refreshWorkspaceData(activeWsId, e.target.value);
            }}
          >
            {operations.length === 0 && <option value="">No active operation</option>}
            {operations.map((o) => (
              <option key={o.id} value={o.id}>{o.name} · {o.status}</option>
            ))}
          </select>

          {activeOpId && (
            <>
              <button className="btn btn-platinum" onClick={() => handleOpPower('start')}>Run</button>
              <button className="btn" onClick={() => handleOpPower('pause')}>Pause</button>
            </>
          )}
        </div>

        <div className="topbar-actions">
          {activeOp && <span className="capsule">Budget · {tokPct}%</span>}
          <span className="capsule">
            <span className={health?.runner_mtls13_ok ? 'pearl pearl-live' : 'pearl pearl-rose'} />
            Mesh v2.0
          </span>
          {pendingApprovals.length > 0 && (
            <button className="btn btn-danger-soft" onClick={() => { setFullGraph(false); setNav('approvals'); }}>
              {pendingApprovals.length} Awaiting Review
            </button>
          )}
          <button className={fullGraph ? 'btn btn-platinum' : 'btn'} onClick={() => setFullGraph((f) => !f)}>
            <IconTopology /> Topology
          </button>
          <button className="btn" onClick={() => setPaletteOpen(true)}>
            <IconSearch /> Search
          </button>
          <button className="btn" onClick={() => { setPwMsg(''); setCurPw(''); setNewPw(''); setPwModalOpen(true); }}>
            Passphrase
          </button>
          <button className="btn" onClick={handleLogout}>Sign Out</button>
        </div>
      </header>

      <div className="studio-body">
        <nav className="glass-dock">
          <div className="dock-section">
            <div className="dock-heading">Studio</div>
            <button className={nav === 'workbench' && !fullGraph ? 'dock-item active' : 'dock-item'} onClick={() => { setFullGraph(false); setNav('workbench'); }}>
              <span className="dock-item-left"><IconStudio /> Command Studio</span>
            </button>
            <button className={fullGraph ? 'dock-item active' : 'dock-item'} onClick={() => setFullGraph((f) => !f)}>
              <span className="dock-item-left"><IconTopology /> Topology</span>
              <span className="count-pill">G</span>
            </button>
            <button className={nav === 'assets' && !fullGraph ? 'dock-item active' : 'dock-item'} onClick={() => { setFullGraph(false); setNav('assets'); }}>
              <span className="dock-item-left"><IconSurface /> Attack Surface</span>
              <span className="count-pill">{assets.length}</span>
            </button>

            <div className="dock-heading">Offensive v2.0</div>
            <button className={nav === 'forge' && !fullGraph ? 'dock-item active' : 'dock-item'} onClick={() => { setFullGraph(false); setNav('forge'); }}>
              <span className="dock-item-left"><IconForge /> Packet Forge</span>
              <span className="count-pill">{forgeRuns.length}</span>
            </button>
            <button className={nav === 'authtwin' && !fullGraph ? 'dock-item active' : 'dock-item'} onClick={() => { setFullGraph(false); setNav('authtwin'); }}>
              <span className="dock-item-left"><IconPersonas /> Auth-Twin &amp; OAST</span>
              <span className="count-pill">{personas.length}</span>
            </button>
            <button className={nav === 'chains' && !fullGraph ? 'dock-item active' : 'dock-item'} onClick={() => { setFullGraph(false); setNav('chains'); }}>
              <span className="dock-item-left"><IconChain /> Attack Paths</span>
              <span className="count-pill">{killChains.length}</span>
            </button>
            <button className={nav === 'whitebox' && !fullGraph ? 'dock-item active' : 'dock-item'} onClick={() => { setFullGraph(false); setNav('whitebox'); }}>
              <span className="dock-item-left"><IconCode /> Source Fusion</span>
              <span className="count-pill">{whiteboxScans.length}</span>
            </button>
            <button className={nav === 'cli' && !fullGraph ? 'dock-item active' : 'dock-item'} onClick={() => { setFullGraph(false); setNav('cli'); }}>
              <span className="dock-item-left"><IconTerminal /> Sandbox CLI</span>
              <span className="count-pill">SH/PS</span>
            </button>

            <div className="dock-heading">Governance</div>
            <button className={nav === 'approvals' && !fullGraph ? 'dock-item active' : 'dock-item'} onClick={() => { setFullGraph(false); setNav('approvals'); }}>
              <span className="dock-item-left"><IconShield /> Review Gate</span>
              <span className="count-pill">{pendingApprovals.length}</span>
            </button>
            <button className={nav === 'traffic' && !fullGraph ? 'dock-item active' : 'dock-item'} onClick={() => { setFullGraph(false); setNav('traffic'); }}>
              <span className="dock-item-left"><IconStream /> Network Stream</span>
              <span className="count-pill">{traffic.length}</span>
            </button>
            <button className={nav === 'models' && !fullGraph ? 'dock-item active' : 'dock-item'} onClick={() => { setFullGraph(false); setNav('models'); }}>
              <span className="dock-item-left"><IconSpark /> Intelligence</span>
              <span className="count-pill">{llmProfiles.length}</span>
            </button>
          </div>

          <div className="luxe-card">
            <div className="card-head">
              <span className="subtle-text">v2.0 Suite (8/8)</span>
              <span className="pearl pearl-live" />
            </div>
            <div className="muted-meta">
              {health?.registered_tools_count ?? 42} tools · {health?.audit_chain?.checked_entries ?? 0} ledger events
            </div>
            {statusBanner && <div className="muted-meta">{statusBanner}</div>}
          </div>
        </nav>

        <main className="studio-stage">
          {fullGraph ? (
            <DualGraphCanvas
              nodes={graphBundle?.nodes || []}
              edges={graphBundle?.edges || []}
              anchors={graphBundle?.anchors || []}
              assets={graphBundle?.assets || assets}
              coveragePercent={graphBundle?.overview?.coverage_percent || 0}
              killChainCount={killChains.length}
              fullViewport
              onExitFullscreen={() => setFullGraph(false)}
            />
          ) : nav === 'workbench' ? (
            <div className="bento-3col">
              <section className="glass-island">
                <div className="island-header">
                  <div>
                    <div className="island-title">Mission &amp; Reasoning</div>
                    <div className="island-subtitle">{(graphBundle?.overview?.coverage_percent || 0).toFixed(0)}% surface coverage</div>
                  </div>
                </div>
                <div className="island-scroll">
                  <div className="luxe-card">
                    <div className="card-heading">New Assessment</div>
                    <label className="luxe-label">Title</label>
                    <input className="luxe-input" value={newOpName} onChange={(e) => setNewOpName(e.target.value)} />
                    <label className="luxe-label">Objective</label>
                    <textarea className="luxe-textarea" rows={2} value={newOpGoal} onChange={(e) => setNewOpGoal(e.target.value)} />
                    <label className="luxe-label">Pacing Profile</label>
                    <select className="luxe-select" value={newOpNoise} onChange={(e) => setNewOpNoise(e.target.value)}>
                      <option value="quiet">Quiet · 1 req/s</option>
                      <option value="balanced">Balanced · 4 req/s</option>
                      <option value="aggressive">Accelerated · 20 req/s</option>
                    </select>
                    <div className="action-row">
                      <button className="btn btn-platinum" onClick={handleCreateOp}>Create Assessment</button>
                    </div>
                  </div>

                  {(graphBundle?.nodes || []).map((n) => (
                    <div key={n.id} className="luxe-card">
                      <div className="card-head">
                        <span className="capsule capsule-silver">{n.node_type}</span>
                        <span className="muted-meta">{n.status}</span>
                      </div>
                      <div className="card-heading">{n.title}</div>
                      {n.body && <div className="subtle-text">{n.body.slice(0, 120)}</div>}
                    </div>
                  ))}
                </div>
              </section>

              <section className="glass-island">
                <div className="island-header">
                  <div>
                    <div className="island-title">Vulnerability Cases &amp; Fix PoCs</div>
                    <div className="island-subtitle">Root-cause CWE clustering, SARIF 2.1 &amp; regression scripts</div>
                  </div>
                  <div className="topbar-actions">
                    <button className="btn" onClick={handleClusterCases}>Group</button>
                    <button className="btn btn-platinum" onClick={() => handleDownloadText(`/api/v1/workspaces/${activeWsId}/reports/export?format=sarif`, 'atreyu-report.sarif.json', 'application/sarif+json')}>
                      SARIF
                    </button>
                    <button className="btn" onClick={() => handleDownloadText(`/api/v1/workspaces/${activeWsId}/regression?format=ps1`, 'verify-fix.ps1', 'text/plain')}>
                      Fix .ps1
                    </button>
                    <button className="btn" onClick={() => handleDownloadText(`/api/v1/workspaces/${activeWsId}/regression?format=sh`, 'verify-fix.sh', 'text/plain')}>
                      Fix .sh
                    </button>
                  </div>
                </div>
                <div className="island-scroll">
                  {cases.length === 0 && (graphBundle?.findings || []).length === 0 && (
                    <div className="subtle-text">No vulnerabilities recorded yet. Launch an assessment, use Source Fusion, or open Packet Forge.</div>
                  )}
                  {cases.map((c) => (
                    <div key={c.case.id} className="luxe-card">
                      <div className="card-head">
                        <span className="capsule capsule-rose">
                          <span className="pearl pearl-rose" />
                          {c.case.severity} · CVSS {c.case.cvss_score.toFixed(1)}
                        </span>
                        <span className="muted-meta">{c.case.cwe_id}</span>
                      </div>
                      <div className="card-heading">{c.case.title}</div>
                      <div className="subtle-text">{c.case.remediation_md}</div>
                      <div className="muted-meta">{c.findings?.length || 0} affected endpoints</div>
                    </div>
                  ))}

                  {coPilotReply && (
                    <div className="luxe-card">
                      <div className="muted-meta">Atreyu Co-Pilot</div>
                      <div className="subtle-text">{coPilotReply}</div>
                    </div>
                  )}
                </div>

                <div className="copilot-dock">
                  <input
                    className="luxe-input"
                    placeholder="Ask Atreyu anything (start with /btw for read-only questions)..."
                    value={coPilotInput}
                    onChange={(e) => setCoPilotInput(e.target.value)}
                    onKeyDown={(e) => { if (e.key === 'Enter') handleCoPilotSend(); }}
                  />
                  <button className="btn btn-platinum" onClick={handleCoPilotSend}>Ask</button>
                </div>
              </section>

              <section className="glass-island">
                <div className="segmented-bar">
                  <button className={inspectorTab === 'sse' ? 'seg-btn active' : 'seg-btn'} onClick={() => setInspectorTab('sse')}>Activity</button>
                  <button className={inspectorTab === 'traces' ? 'seg-btn active' : 'seg-btn'} onClick={() => setInspectorTab('traces')}>Agents</button>
                  <button className={inspectorTab === 'http' ? 'seg-btn active' : 'seg-btn'} onClick={() => setInspectorTab('http')}>Evidence</button>
                  <button className={inspectorTab === 'minigraph' ? 'seg-btn active' : 'seg-btn'} onClick={() => setInspectorTab('minigraph')}>Graph</button>
                </div>

                {inspectorTab === 'minigraph' ? (
                  <div className="island-scroll">
                    <DualGraphCanvas
                      nodes={graphBundle?.nodes || []}
                      edges={graphBundle?.edges || []}
                      anchors={graphBundle?.anchors || []}
                      assets={graphBundle?.assets || assets}
                      coveragePercent={graphBundle?.overview?.coverage_percent || 0}
                      killChainCount={killChains.length}
                    />
                  </div>
                ) : (
                  <div className="island-scroll">
                    {inspectorTab === 'sse' && sseEvents.map((ev) => (
                      <div key={ev.seq} className="luxe-card">
                        <div className="card-head">
                          <span className="capsule"><span className="pearl pearl-silver" /> {ev.event_type}</span>
                          <span className="muted-meta">#{ev.seq}</span>
                        </div>
                        <div className="subtle-text">{ev.message}</div>
                      </div>
                    ))}

                    {inspectorTab === 'traces' && (
                      <>
                        {(graphBundle?.worker_runs || []).map((wr) => (
                          <div key={wr.id} className="luxe-card" onClick={() => inspectWorkerRun(wr.id)}>
                            <div className="card-head">
                              <span className="card-heading">Agent Run · {wr.id.slice(0, 8)}</span>
                              <span className="capsule">{wr.status}</span>
                            </div>
                            <div className="muted-meta">{wr.turns_used} turns · {wr.budget_tokens_used.toLocaleString()} tokens</div>
                          </div>
                        ))}
                        {selectedTraces.map((st) => (
                          <div key={st.id}>
                            <label className="luxe-label">Step {st.step_seq} · {st.tool_name}</label>
                            <pre className="code-well">{st.output_text}</pre>
                          </div>
                        ))}
                      </>
                    )}

                    {inspectorTab === 'http' && (
                      selectedExchange ? (
                        <>
                          <label className="luxe-label">Request</label>
                          <pre className="code-well">{selectedExchange.raw_request}</pre>
                          <label className="luxe-label">Response</label>
                          <pre className="code-well">{selectedExchange.raw_response}</pre>
                        </>
                      ) : (
                        <div className="subtle-text">Select a request in Network Stream to inspect raw HTTP proof.</div>
                      )
                    )}
                  </div>
                )}
              </section>
            </div>
          ) : nav === 'cli' ? (
            <SandboxCLI
              workspaceId={activeWsId}
              operationId={activeOpId}
              onExecuted={() => refreshWorkspaceData(activeWsId, activeOpId)}
              onOpenApprovals={() => setNav('approvals')}
            />
          ) : nav === 'whitebox' ? (
            <div className="bento-2col">
              <section className="glass-island">
                <div className="island-header">
                  <div>
                    <div className="island-title">Hybrid Source-to-Surface SAST + DAST</div>
                    <div className="island-subtitle">Go AST, Express/TS, Python FastAPI/Flask, Spring &amp; ASP.NET</div>
                  </div>
                </div>
                <div className="island-scroll">
                  <div className="luxe-card">
                    <div className="card-heading">Target DAST Origin Mapping (ROE Checked)</div>
                    <label className="luxe-label">Live Target Base Origin</label>
                    <input className="luxe-input" value={wbOrigin} onChange={(e) => setWbOrigin(e.target.value)} placeholder="http://host.docker.internal:3000" />
                    <label className="luxe-label">Upload Source Files (.go, .js, .ts, .py, .java, .cs)</label>
                    <input type="file" multiple accept=".go,.js,.jsx,.ts,.tsx,.py,.java,.cs" className="luxe-input" onChange={handleWhiteboxFileUpload} />
                  </div>

                  <div className="luxe-card">
                    <div className="card-heading">Or Analyze Inline Source Snippet</div>
                    <label className="luxe-label">Filename (Sets AST / Language Parser)</label>
                    <input className="luxe-input" value={wbFilename} onChange={(e) => setWbFilename(e.target.value)} />
                    <label className="luxe-label">Source Code</label>
                    <textarea className="luxe-textarea code-textarea" rows={9} value={wbContent} onChange={(e) => setWbContent(e.target.value)} />
                    <div className="action-row">
                      <button
                        className="btn btn-platinum"
                        onClick={() => handleWhiteboxAnalyze([{ filename: wbFilename, content: wbContent }])}
                      >
                        Analyze &amp; Fuse to Surface
                      </button>
                    </div>
                  </div>
                </div>
              </section>

              <section className="glass-island">
                <div className="island-header">
                  <div>
                    <div className="island-title">Extracted Code Routes &amp; SAST Sinks</div>
                    <div className="island-subtitle">
                      {whiteboxReport
                        ? `${whiteboxReport.routes?.length || 0} routes (${whiteboxReport.unprotected_routes} auth gaps) · ${whiteboxReport.sinks?.length || 0} SAST sinks · ${whiteboxReport.hypotheses_seeded} DAST plans`
                        : 'Upload or analyze code to map routes & SAST sinks onto Attack Surface'}
                    </div>
                  </div>
                </div>
                <div className="island-scroll">
                  {whiteboxReport && (
                    <>
                      <label className="luxe-label">Discovered Backend Routes &amp; Middleware Posture</label>
                      {(whiteboxReport.routes || []).map((rt, idx) => (
                        <div key={idx} className="luxe-card">
                          <div className="card-head">
                            <span className="capsule capsule-silver">{rt.method} {rt.path}</span>
                            <span className={rt.auth_protected ? 'capsule capsule-mint' : 'capsule capsule-rose'}>
                              {rt.auth_protected ? 'Auth Middleware' : 'Unprotected Gap'}
                            </span>
                          </div>
                          <div className="muted-meta">
                            {rt.filename}:{rt.line} ({rt.language}) · {rt.fused_to_surface ? 'Fused to Attack Surface' : 'Static Only'}
                          </div>
                          {rt.mapped_url && (
                            <div className="action-row">
                              <button
                                className="btn"
                                onClick={() => {
                                  setForgeMethod(rt.method);
                                  setForgeUrl(rt.mapped_url || '');
                                  setNav('forge');
                                }}
                              >
                                Test Reachability in Packet Forge
                              </button>
                            </div>
                          )}
                        </div>
                      ))}

                      <label className="luxe-label">Static Vulnerability Sinks &amp; DAST Reachability Plans</label>
                      {(whiteboxReport.sinks || []).map((sk, idx) => (
                        <div key={idx} className="luxe-card">
                          <div className="card-head">
                            <span className="capsule capsule-rose">{sk.cwe} · {sk.severity}</span>
                            <span className="muted-meta">{sk.filename}:{sk.line}</span>
                          </div>
                          <div className="card-heading">{sk.title}</div>
                          <pre className="code-well">{sk.snippet_scrubbed}</pre>
                          <div className="subtle-text">{sk.verification_plan}</div>
                        </div>
                      ))}
                    </>
                  )}

                  {whiteboxScans.length > 0 && (
                    <>
                      <label className="luxe-label">Recent Source Fusion Scans</label>
                      {whiteboxScans.map((sc) => (
                        <div key={sc.id} className="luxe-card">
                          <div className="card-head">
                            <span className="card-heading">{sc.filename}</span>
                            <span className="capsule">{sc.language}</span>
                          </div>
                          <div className="muted-meta">
                            {sc.routes_discovered} routes ({sc.unprotected_routes} gaps) · {sc.sast_sinks_found} sinks · {sc.hypotheses_seeded} DAST plans
                          </div>
                        </div>
                      ))}
                    </>
                  )}
                </div>
              </section>
            </div>
          ) : nav === 'forge' ? (
            <div className="bento-2col">
              <section className="glass-island">
                <div className="island-header">
                  <div>
                    <div className="island-title">Packet Forge Repeater</div>
                    <div className="island-subtitle">ROE-locked request tampering &amp; concurrency race gate</div>
                  </div>
                </div>
                <div className="island-scroll">
                  <div className="action-row">
                    <select className="luxe-select" value={forgeMethod} onChange={(e) => setForgeMethod(e.target.value)}>
                      <option value="GET">GET</option>
                      <option value="POST">POST</option>
                      <option value="PUT">PUT</option>
                      <option value="PATCH">PATCH</option>
                      <option value="HEAD">HEAD</option>
                      <option value="OPTIONS">OPTIONS</option>
                    </select>
                  </div>
                  <label className="luxe-label">Target URL (Must Match Workspace ROE)</label>
                  <input className="luxe-input" value={forgeUrl} onChange={(e) => setForgeUrl(e.target.value)} />
                  <label className="luxe-label">Headers (JSON Object — Sensitive Keys Sealed at Rest)</label>
                  <textarea className="luxe-textarea code-textarea" rows={4} value={forgeHeadersJson} onChange={(e) => setForgeHeadersJson(e.target.value)} />
                  <label className="luxe-label">Request Body</label>
                  <textarea className="luxe-textarea code-textarea" rows={4} value={forgeBody} onChange={(e) => setForgeBody(e.target.value)} />
                  {forgeBaselineId && <div className="muted-meta">Diffing against baseline traffic #{forgeBaselineId.slice(0, 8)}</div>}
                  <div className="action-row">
                    <button className="btn btn-platinum" onClick={handleForgeReplay}>Send &amp; Diff</button>
                    <button className="btn" onClick={handleForgeConcurrencyQueue}>Queue 4x Race Check (Stage-3)</button>
                    {forgeResult?.forge_run_id && (
                      <button className="btn btn-danger-soft" onClick={handlePromoteForgeDiff}>Promote to Finding</button>
                    )}
                  </div>
                  {forgePromoteMsg && (
                    <div className="action-row">
                      <span className="capsule capsule-mint">{forgePromoteMsg}</span>
                      <button className="btn" onClick={() => setNav('workbench')}>View in Command Studio</button>
                    </div>
                  )}
                  {forgePromoteErr && (
                    <div className="action-row">
                      <span className="capsule capsule-rose">{forgePromoteErr}</span>
                    </div>
                  )}
                </div>
              </section>

              <section className="glass-island">
                <div className="island-header">
                  <div>
                    <div className="island-title">Differential Response Inspector</div>
                    <div className="island-subtitle">
                      {forgeResult
                        ? `HTTP ${forgeResult.replay_status} · ${forgeResult.replay_ms} ms · Byte Delta ${forgeResult.byte_delta >= 0 ? '+' : ''}${forgeResult.byte_delta}`
                        : 'Send a request to inspect live response & line diff'}
                    </div>
                  </div>
                </div>
                <div className="island-scroll">
                  {forgeResult ? (
                    <>
                      <label className="luxe-label">Highlighted Body Diff (+ Added / - Removed)</label>
                      <div className="diff-well">
                        {(forgeResult.diff_lines || []).map((dl, idx) => (
                          <div
                            key={idx}
                            className={
                              dl.kind === 'added'
                                ? 'diff-row diff-added'
                                : dl.kind === 'removed'
                                  ? 'diff-row diff-removed'
                                  : 'diff-row diff-same'
                            }
                          >
                            {dl.kind === 'added' ? '+ ' : dl.kind === 'removed' ? '- ' : '  '}
                            {dl.text}
                          </div>
                        ))}
                      </div>
                      <label className="luxe-label">Sanitized Response Wire</label>
                      <pre className="code-well">{forgeResult.sanitized_response}</pre>
                    </>
                  ) : (
                    <div className="subtle-text">Tip: Click any row in Network Stream or Source Fusion to open it in Packet Forge.</div>
                  )}
                </div>
              </section>
            </div>
          ) : nav === 'authtwin' ? (
            <div className="bento-2col">
              <section className="glass-island">
                <div className="island-header">
                  <div>
                    <div className="island-title">Auth-Twin Persona Vault &amp; EchoPost</div>
                    <div className="island-subtitle">AES-256-GCM role credentials &amp; :8789 blind OAST canaries</div>
                  </div>
                </div>
                <div className="island-scroll">
                  <div className="luxe-card">
                    <div className="card-heading">Save Encrypted Persona</div>
                    <label className="luxe-label">Persona Name &amp; Tier</label>
                    <div className="action-row">
                      <input className="luxe-input" value={personaName} onChange={(e) => setPersonaName(e.target.value)} placeholder="e.g. Admin or BasicUser" />
                      <select className="luxe-select" value={personaTier} onChange={(e) => setPersonaTier(e.target.value as 'high' | 'low' | 'anonymous')}>
                        <option value="high">High Privilege (Admin/Owner)</option>
                        <option value="low">Low Privilege (Standard User)</option>
                        <option value="anonymous">Unauthenticated (Anonymous)</option>
                      </select>
                    </div>
                    <label className="luxe-label">Auth Headers JSON (Sealed with Row AAD)</label>
                    <textarea className="luxe-textarea code-textarea" rows={3} value={personaHeadersJson} onChange={(e) => setPersonaHeadersJson(e.target.value)} />
                    <div className="action-row">
                      <button
                        className="btn btn-platinum"
                        onClick={async () => {
                          try {
                            const hdrs = personaHeadersJson.trim() ? (JSON.parse(personaHeadersJson) as Record<string, string>) : {};
                            await apiJSON(`/api/v1/workspaces/${activeWsId}/personas`, {
                              method: 'POST',
                              body: JSON.stringify({ name: personaName, privilege_tier: personaTier, headers: hdrs })
                            });
                            setStatusBanner(`Sealed persona: ${personaName}`);
                            await refreshWorkspaceData(activeWsId, activeOpId);
                          } catch (e) {
                            setStatusBanner((e as Error).message);
                          }
                        }}
                      >
                        Seal Persona
                      </button>
                    </div>
                  </div>

                  {personas.map((p) => (
                    <div key={p.id} className="luxe-card">
                      <div className="card-head">
                        <span className="card-heading">{p.name}</span>
                        <span className="capsule capsule-silver">{p.privilege_tier}</span>
                      </div>
                      <div className="muted-meta">Sealed headers: {(p.header_keys || []).join(', ') || 'none'}</div>
                    </div>
                  ))}

                  <div className="luxe-card">
                    <div className="card-heading">Mint EchoPost OAST Canary (:8789)</div>
                    <label className="luxe-label">Probe Label</label>
                    <input className="luxe-input" value={oastLabel} onChange={(e) => setOastLabel(e.target.value)} />
                    <div className="action-row">
                      <button
                        className="btn btn-platinum"
                        onClick={async () => {
                          try {
                            await apiJSON(`/api/v1/workspaces/${activeWsId}/oast/probes`, {
                              method: 'POST',
                              body: JSON.stringify({ operation_id: activeOpId, label: oastLabel })
                            });
                            setStatusBanner(`Minted canary: ${oastLabel}`);
                            await refreshWorkspaceData(activeWsId, activeOpId);
                          } catch (e) {
                            setStatusBanner((e as Error).message);
                          }
                        }}
                      >
                        Mint HMAC Canary
                      </button>
                    </div>
                  </div>
                </div>
              </section>

              <section className="glass-island">
                <div className="island-header">
                  <div>
                    <div className="island-title">BOLA / IDOR Matrix &amp; Live OAST Callbacks</div>
                    <div className="island-subtitle">Jaccard JSON schema &amp; Shannon entropy comparison</div>
                  </div>
                </div>
                <div className="island-scroll">
                  <div className="luxe-card">
                    <div className="card-heading">Run Differential BOLA Check</div>
                    <label className="luxe-label">Target Endpoint URL</label>
                    <input className="luxe-input" value={bolaUrl} onChange={(e) => setBolaUrl(e.target.value)} />
                    <label className="luxe-label">High Persona vs. Low Persona (Blank = Anonymous)</label>
                    <div className="action-row">
                      <select className="luxe-select" value={bolaHighId} onChange={(e) => setBolaHighId(e.target.value)}>
                        <option value="">Select High Persona...</option>
                        {personas.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.privilege_tier})</option>)}
                      </select>
                      <select className="luxe-select" value={bolaLowId} onChange={(e) => setBolaLowId(e.target.value)}>
                        <option value="">Unauthenticated (Anonymous)</option>
                        {personas.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.privilege_tier})</option>)}
                      </select>
                    </div>
                    <div className="action-row">
                      <button
                        className="btn btn-platinum"
                        onClick={async () => {
                          try {
                            const v = await apiJSON<BOLAVerdict>(`/api/v1/workspaces/${activeWsId}/bola/test`, {
                              method: 'POST',
                              body: JSON.stringify({
                                operation_id: activeOpId,
                                target_url: bolaUrl,
                                method: 'GET',
                                high_persona_id: bolaHighId,
                                low_persona_id: bolaLowId
                              })
                            });
                            setLastBolaVerdict(v);
                            await refreshWorkspaceData(activeWsId, activeOpId);
                          } catch (e) {
                            setStatusBanner((e as Error).message);
                          }
                        }}
                      >
                        Test Access Control
                      </button>
                    </div>
                  </div>

                  {lastBolaVerdict && (
                    <div className="luxe-card">
                      <div className="card-head">
                        <span className={lastBolaVerdict.vulnerable ? 'capsule capsule-rose' : 'capsule capsule-mint'}>
                          {lastBolaVerdict.vulnerable ? `VULNERABLE · ${lastBolaVerdict.cwe}` : 'ACCESS ENFORCED'}
                        </span>
                        <span className="muted-meta">Similarity {(lastBolaVerdict.schema_similarity * 100).toFixed(0)}%</span>
                      </div>
                      <div className="subtle-text">{lastBolaVerdict.summary}</div>
                    </div>
                  )}

                  {bolaAudits.map((a) => (
                    <div key={a.id} className="luxe-card">
                      <div className="card-head">
                        <span className="subtle-text">{a.method} {a.target_url}</span>
                        <span className={a.vulnerable ? 'capsule capsule-rose' : 'capsule'}>{a.vulnerable ? 'BOLA' : 'SAFE'}</span>
                      </div>
                      <div className="muted-meta">{a.high_persona} ({a.high_status}) vs {a.low_persona} ({a.low_status})</div>
                    </div>
                  ))}

                  <label className="luxe-label">Active EchoPost OAST Canaries (:8789)</label>
                  {oastProbes.map((pr) => (
                    <div key={pr.id} className="luxe-card">
                      <div className="card-head">
                        <span className="card-heading">{pr.label || 'OAST Probe'}</span>
                        <span className={pr.hit_count > 0 ? 'capsule capsule-rose' : 'capsule'}>Hits · {pr.hit_count}</span>
                      </div>
                      <pre className="code-well">{pr.callback_url}</pre>
                    </div>
                  ))}
                </div>
              </section>
            </div>
          ) : nav === 'chains' ? (
            <div className="bento-2col">
              <section className="glass-island">
                <div className="island-header">
                  <div>
                    <div className="island-title">Multi-Hop Kill-Chains</div>
                    <div className="island-subtitle">MITRE ATT&amp;CK &amp; OWASP correlated attack paths</div>
                  </div>
                  <button className="btn btn-platinum" onClick={handleSynthesizeChains}>Synthesize All</button>
                </div>
                <div className="island-scroll">
                  {killChains.length === 0 && (
                    <div className="subtle-text">Click "Synthesize All" to correlate Dual-Graph findings into multi-hop attack paths.</div>
                  )}
                  {killChains.map((kc, i) => (
                    <div key={kc.id || i} className="luxe-card">
                      <div className="card-head">
                        <span className="capsule capsule-rose">{kc.severity} · Score {kc.composite_score.toFixed(1)}</span>
                        <span className="muted-meta">{kc.source_mode}</span>
                      </div>
                      <div className="card-heading">{kc.title}</div>
                      <div className="subtle-text">{kc.narrative_md}</div>
                      {(kc.steps || []).map((st) => (
                        <div key={st.stage} className="chain-step">
                          <div className="card-heading">Hop {st.stage} · {st.phase_name}</div>
                          <div className="subtle-text">{st.node_or_finding}</div>
                          <div className="muted-meta">{st.mitre_technique} · {st.owasp_category}</div>
                        </div>
                      ))}
                    </div>
                  ))}
                </div>
              </section>

              <section className="glass-island">
                <div className="island-header">
                  <div>
                    <div className="island-title">Business-Logic &amp; SAST to DAST Hypotheses</div>
                    <div className="island-subtitle">Semantic BOLA, BFLA &amp; code-reachability plans</div>
                  </div>
                </div>
                <div className="island-scroll">
                  {hypotheses.map((h, idx) => (
                    <div key={h.id || idx} className="luxe-card">
                      <div className="card-head">
                        <span className="capsule capsule-silver">{h.cwe_id} · {h.priority}</span>
                        <span className="muted-meta">{h.owasp_category}</span>
                      </div>
                      <div className="card-heading">{h.hypothesis_title}</div>
                      <div className="muted-meta">{h.endpoint_url}</div>
                      <div className="subtle-text">{h.verification_plan}</div>
                    </div>
                  ))}
                </div>
              </section>
            </div>
          ) : nav === 'assets' ? (
            <div className="bento-2col">
              <section className="glass-island">
                <div className="island-header">
                  <div>
                    <div className="island-title">Scope, Vision &amp; Scan Import</div>
                    <div className="island-subtitle">Strict boundaries &amp; multimodal diagram extraction</div>
                  </div>
                </div>
                <div className="island-scroll">
                  <div className="luxe-card">
                    <div className="card-heading">Add Boundary Rule</div>
                    <div className="action-row">
                      <select className="luxe-select" value={newScopeEffect} onChange={(e) => setNewScopeEffect(e.target.value as 'allow' | 'deny')}>
                        <option value="allow">Allow Target</option>
                        <option value="deny">Block Target</option>
                      </select>
                      <select className="luxe-select" value={newScopeKind} onChange={(e) => setNewScopeKind(e.target.value as 'host_port' | 'domain' | 'wildcard' | 'cidr')}>
                        <option value="host_port">Exact Host:Port</option>
                        <option value="domain">Domain</option>
                        <option value="wildcard">Wildcard</option>
                        <option value="cidr">CIDR Subnet</option>
                      </select>
                    </div>
                    <label className="luxe-label">Target Pattern</label>
                    <input className="luxe-input" value={newScopePattern} onChange={(e) => setNewScopePattern(e.target.value)} />
                    <div className="action-row">
                      <button
                        className="btn btn-platinum"
                        onClick={async () => {
                          try {
                            await apiJSON(`/api/v1/workspaces/${activeWsId}/scope`, {
                              method: 'POST',
                              body: JSON.stringify({ rule_effect: newScopeEffect, target_kind: newScopeKind, pattern: newScopePattern })
                            });
                            setStatusBanner(`Saved boundary: ${newScopePattern}`);
                            await refreshWorkspaceData(activeWsId, activeOpId);
                          } catch (e) {
                            setStatusBanner((e as Error).message);
                          }
                        }}
                      >
                        Save Boundary
                      </button>
                    </div>
                  </div>

                  {scopeRules.map((r) => (
                    <div key={r.id} className="luxe-card">
                      <div className="card-head">
                        <span className={r.rule_effect === 'allow' ? 'capsule capsule-silver' : 'capsule capsule-rose'}>
                          {r.rule_effect === 'allow' ? 'Allowed' : 'Blocked'} · {r.target_kind}
                        </span>
                        <span className="subtle-text">{r.pattern}</span>
                      </div>
                    </div>
                  ))}

                  <div className="luxe-card">
                    <div className="card-heading">OpenAI Vision Architecture Extractor</div>
                    <label className="luxe-label">Diagram Context Hint</label>
                    <input className="luxe-input" value={visionHint} onChange={(e) => setVisionHint(e.target.value)} />
                    <label className="luxe-label">Upload PNG / JPEG / WebP Diagram (ROE Filtered)</label>
                    <input type="file" accept="image/png,image/jpeg,image/webp" className="luxe-input" onChange={handleVisionUpload} />
                  </div>

                  <div className="luxe-card">
                    <div className="card-heading">Import External Scan</div>
                    <label className="luxe-label">Scanner Format</label>
                    <select className="luxe-select" value={ingestFormat} onChange={(e) => setIngestFormat(e.target.value)}>
                      <option value="pd_jsonl">Subfinder / Httpx / Nuclei (JSONL)</option>
                      <option value="nmap_xml">Nmap XML</option>
                      <option value="har_json">Browser HAR v1.2</option>
                      <option value="burp_xml">Burp Suite XML</option>
                    </select>
                    <label className="luxe-label">Scan Payload</label>
                    <textarea className="luxe-textarea" rows={3} value={ingestPayload} onChange={(e) => setIngestPayload(e.target.value)} />
                    <div className="action-row">
                      <button
                        className="btn btn-platinum"
                        onClick={async () => {
                          try {
                            const r = await apiJSON<{ assets_imported: number; findings_imported: number }>(
                              `/api/v1/workspaces/${activeWsId}/ingest`,
                              {
                                method: 'POST',
                                body: JSON.stringify({ format: ingestFormat, operation_id: activeOpId, payload: ingestPayload })
                              }
                            );
                            setIngestPayload('');
                            setStatusBanner(`Imported ${r.assets_imported} assets & ${r.findings_imported} findings`);
                            await refreshWorkspaceData(activeWsId, activeOpId);
                          } catch (e) {
                            setStatusBanner((e as Error).message);
                          }
                        }}
                      >
                        Import Assets
                      </button>
                    </div>
                  </div>
                </div>
              </section>

              <section className="glass-island">
                <div className="island-header">
                  <div>
                    <div className="island-title">Discovered Surface</div>
                    <div className="island-subtitle">{assets.length} indexed endpoints &amp; hosts</div>
                  </div>
                </div>
                <div className="island-scroll">
                  <table className="luxe-table">
                    <thead>
                      <tr><th>Kind</th><th>Endpoint / Resource</th><th>Host</th><th>Port</th><th>State</th></tr>
                    </thead>
                    <tbody>
                      {assets.map((a) => (
                        <tr key={a.id}>
                          <td><span className="capsule">{a.asset_type}</span></td>
                          <td>{a.canonical_value}</td>
                          <td>{a.host}</td>
                          <td>{a.port ?? '—'}</td>
                          <td>{a.enrichment_status}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            </div>
          ) : nav === 'approvals' ? (
            <section className="glass-island">
              <div className="island-header">
                <div>
                  <div className="island-title">Verification Gate</div>
                  <div className="island-subtitle">Cryptographically pinned actions &amp; race checks awaiting authorization</div>
                </div>
              </div>
              <div className="island-scroll">
                <table className="luxe-table">
                  <thead>
                    <tr><th>Status</th><th>Tool</th><th>Action Preview</th><th>Snapshot Digest</th><th>Review</th></tr>
                  </thead>
                  <tbody>
                    {approvals.map((ap) => (
                      <tr key={ap.id} onClick={() => setActiveApprovalId(ap.id)}>
                        <td><span className={ap.status === 'pending' ? 'capsule capsule-rose' : 'capsule'}>{ap.status}</span></td>
                        <td>{ap.tool_name}</td>
                        <td>{ap.command_preview}</td>
                        <td>{ap.script_sha256.slice(0, 16)}…</td>
                        <td><button className="btn btn-platinum">Inspect</button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          ) : nav === 'traffic' ? (
            <div className="bento-2col">
              <section className="glass-island">
                <div className="island-header">
                  <div>
                    <div className="island-title">Network Stream</div>
                    <div className="island-subtitle">Click any row to inspect or open in Packet Forge</div>
                  </div>
                  <div className="topbar-actions">
                    <a className="btn" href="/api/v1/proxy/ca.crt">Root CA</a>
                    <button
                      className="btn btn-platinum"
                      onClick={async () => {
                        const res = await apiJSON<{ extension_token: string }>('/api/v1/extension/tokens', {
                          method: 'POST',
                          body: JSON.stringify({ workspace_id: activeWsId, label: 'Browser Extension' })
                        });
                        setMintedExtToken(res.extension_token);
                      }}
                    >
                      New Extension Key
                    </button>
                  </div>
                </div>
                <div className="island-scroll">
                  {mintedExtToken && (
                    <div className="luxe-card">
                      <div className="muted-meta">Extension Key (Copy Once)</div>
                      <pre className="code-well">{mintedExtToken}</pre>
                    </div>
                  )}
                  <table className="luxe-table">
                    <thead>
                      <tr><th>Source</th><th>Method</th><th>Host</th><th>Path</th><th>Forge</th></tr>
                    </thead>
                    <tbody>
                      {traffic.map((t) => (
                        <tr key={t.id} onClick={() => inspectExchange(t)}>
                          <td>{t.capture_source}</td>
                          <td><span className="capsule capsule-silver">{t.method}</span></td>
                          <td>{t.origin}:{t.port}</td>
                          <td>{t.path}</td>
                          <td>
                            <button
                              className="btn"
                              onClick={(ev) => {
                                ev.stopPropagation();
                                inspectExchange(t);
                                setNav('forge');
                              }}
                            >
                              Forge
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>

              <section className="glass-island">
                <div className="island-header">
                  <div>
                    <div className="island-title">Packet Inspector</div>
                    <div className="island-subtitle">Credentials automatically encrypted at rest</div>
                  </div>
                </div>
                <div className="island-scroll">
                  {selectedExchange ? (
                    <>
                      <label className="luxe-label">HTTP Request</label>
                      <pre className="code-well">{selectedExchange.raw_request}</pre>
                      <label className="luxe-label">HTTP Response</label>
                      <pre className="code-well">{selectedExchange.raw_response}</pre>
                      <label className="luxe-label">Hexadecimal Preview</label>
                      <pre className="code-well">{selectedExchange.response_hex}</pre>
                    </>
                  ) : (
                    <div className="subtle-text">Select any exchange on the left to inspect request and response payloads.</div>
                  )}
                </div>
              </section>
            </div>
          ) : (
            <div className="bento-2col">
              <section className="glass-island">
                <div className="island-header">
                  <div>
                    <div className="island-title">Connect Intelligence Model</div>
                    <div className="island-subtitle">Supports OpenAI /v1/responses reasoning &amp; strict schemas</div>
                  </div>
                </div>
                <div className="island-scroll">
                  <label className="luxe-label">Display Name</label>
                  <input className="luxe-input" value={llmName} onChange={(e) => setLlmName(e.target.value)} />
                  <label className="luxe-label">Provider</label>
                  <select className="luxe-select" value={llmProv} onChange={(e) => setLlmProv(e.target.value)}>
                    <option value="openai">OpenAI (Chat or /v1/responses)</option>
                    <option value="anthropic">Anthropic (/v1)</option>
                    <option value="gemini">Google Gemini (/v1beta)</option>
                    <option value="local_openai">Local Studio (Ollama / vLLM)</option>
                    <option value="bedrock">AWS Bedrock</option>
                  </select>
                  <label className="luxe-label">Model Identifier</label>
                  <input className="luxe-input" value={llmModel} onChange={(e) => setLlmModel(e.target.value)} />
                  <label className="luxe-label">Endpoint URL</label>
                  <input className="luxe-input" value={llmUrl} onChange={(e) => setLlmUrl(e.target.value)} />
                  <label className="luxe-label">API Credential</label>
                  <input type="password" className="luxe-input" value={llmKey} onChange={(e) => setLlmKey(e.target.value)} placeholder="Optional for local endpoints" />
                  <div className="action-row">
                    <button className={llmPinLocal ? 'btn capsule-silver' : 'btn'} onClick={() => setLlmPinLocal((p) => !p)}>
                      Local Host Pin · {llmPinLocal ? 'On' : 'Off'}
                    </button>
                    <button
                      className="btn btn-platinum"
                      onClick={async () => {
                        try {
                          await apiJSON('/api/v1/llm/profiles', {
                            method: 'POST',
                            body: JSON.stringify({
                              name: llmName,
                              provider: llmProv,
                              model_id: llmModel,
                              base_url: llmUrl,
                              api_key: llmKey,
                              allow_pinned_local_host: llmPinLocal,
                              role_assignment: 'any'
                            })
                          });
                          setLlmKey('');
                          setStatusBanner(`Saved model: ${llmName}`);
                          await refreshWorkspaceData(activeWsId, activeOpId);
                        } catch (e) {
                          setStatusBanner((e as Error).message);
                        }
                      }}
                    >
                      Save Model
                    </button>
                  </div>
                </div>
              </section>

              <section className="glass-island">
                <div className="island-header">
                  <div>
                    <div className="island-title">Active Model Pool</div>
                    <div className="island-subtitle">Ordered failover &amp; circuit health</div>
                  </div>
                </div>
                <div className="island-scroll">
                  <table className="luxe-table">
                    <thead>
                      <tr><th>Profile</th><th>Provider</th><th>Model</th><th>Endpoint</th><th>Health</th></tr>
                    </thead>
                    <tbody>
                      {llmProfiles.map((p) => (
                        <tr key={String(p.id)}>
                          <td>{String(p.name)}</td>
                          <td><span className="capsule">{String(p.provider)}</span></td>
                          <td>{String(p.model_id)}</td>
                          <td>{String(p.base_url)}</td>
                          <td>
                            <span className="capsule">
                              <span className={p.circuit_open ? 'pearl pearl-rose' : 'pearl pearl-live'} />
                              {p.circuit_open ? 'Cooldown' : 'Ready'}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            </div>
          )}
        </main>
      </div>

      {activeApprovalId && (
        <ApprovalModal
          approvalId={activeApprovalId}
          onClose={() => setActiveApprovalId(null)}
          onDecided={() => refreshWorkspaceData(activeWsId, activeOpId)}
        />
      )}

      {pwModalOpen && (
        <div className="glass-backdrop" onClick={() => setPwModalOpen(false)}>
          <div className="glass-modal" onClick={(e) => e.stopPropagation()}>
            <div className="island-header">
              <div>
                <div className="island-title">Update Operator Passphrase</div>
                <div className="island-subtitle">Re-hashes with Argon2id (64 MiB) &amp; revokes other sessions</div>
              </div>
              <button className="btn" onClick={() => setPwModalOpen(false)}>Close</button>
            </div>
            <div className="island-scroll">
              {pwMsg && <div className="capsule capsule-silver">{pwMsg}</div>}
              <label className="luxe-label">Current Passphrase</label>
              <input type="password" className="luxe-input" value={curPw} onChange={(e) => setCurPw(e.target.value)} />
              <label className="luxe-label">New Passphrase (12+ characters)</label>
              <input type="password" className="luxe-input" value={newPw} onChange={(e) => setNewPw(e.target.value)} />
              <div className="action-row">
                <button
                  className="btn btn-platinum"
                  onClick={async () => {
                    try {
                      await apiJSON('/api/v1/auth/password', {
                        method: 'POST',
                        body: JSON.stringify({ current_password: curPw, new_password: newPw })
                      });
                      setPwMsg('Passphrase updated and recorded in audit ledger.');
                      setCurPw('');
                      setNewPw('');
                    } catch (e) {
                      setPwMsg((e as Error).message);
                    }
                  }}
                >
                  Update Passphrase
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {paletteOpen && (
        <CommandPalette commands={commands} onClose={() => setPaletteOpen(false)} />
      )}
    </div>
  );
};
