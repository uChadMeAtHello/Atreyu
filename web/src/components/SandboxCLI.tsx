import React, { useState } from 'react';
import { apiJSON } from '../api';

interface SandboxCLIProps {
  workspaceId: string;
  operationId: string;
  onExecuted: () => void;
  onOpenApprovals: () => void;
}

interface GuardExecResp {
  status: string;
  stage?: string;
  reason?: string;
  approval_request_id?: string;
  script_sha256?: string;
  exit_code?: number;
  stdout?: string;
  traffic_synced?: number;
}

interface CliLogEntry {
  id: number;
  shell: 'linux' | 'powershell';
  command: string;
  status: string;
  output: string;
  pendingApproval?: boolean;
}

function splitShellArgs(raw: string): string[] {
  const out: string[] = [];
  let cur = '';
  let quote: '' | '"' | "'" = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote) {
      if (ch === quote) {
        quote = '';
      } else {
        cur += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur) {
        out.push(cur);
        cur = '';
      }
    } else {
      cur += ch;
    }
  }
  if (cur) {
    out.push(cur);
  }
  return out;
}

export const SandboxCLI: React.FC<SandboxCLIProps> = ({
  workspaceId,
  operationId,
  onExecuted,
  onOpenApprovals
}) => {
  const [shellTab, setShellTab] = useState<'linux' | 'powershell'>('linux');

  // Linux Sandbox State
  const [linuxBinary, setLinuxBinary] = useState('curl');
  const [linuxTarget, setLinuxTarget] = useState('http://host.docker.internal:3003');
  const [linuxArgs, setLinuxArgs] = useState('-sS -i http://host.docker.internal:3003/assets/dojo-bundle.js');
  const [linuxScript, setLinuxScript] = useState('curl -sS -I http://host.docker.internal:3000');
  const [busy, setBusy] = useState(false);

  // PowerShell Console State
  const [psCmd, setPsCmd] = useState('Get-AtreyuHealth');

  // Shared Terminal History
  const [logs, setLogs] = useState<CliLogEntry[]>([]);

  const appendLog = (entry: Omit<CliLogEntry, 'id'>) => {
    setLogs((prev) => [{ ...entry, id: Date.now() + Math.floor(Math.random() * 1000) }, ...prev].slice(0, 40));
  };

  const runLinuxCommand = async () => {
    if (!workspaceId || busy) return;
    setBusy(true);
    const displayCmd =
      linuxBinary === 'sh'
        ? `sh -c "${linuxScript}"`
        : `${linuxBinary} ${linuxArgs}`.trim();
    try {
      const payload =
        linuxBinary === 'sh'
          ? {
              workspace_id: workspaceId,
              operation_id: operationId,
              target: linuxTarget,
              binary: 'sh',
              script_body: linuxScript
            }
          : {
              workspace_id: workspaceId,
              operation_id: operationId,
              target: linuxTarget,
              binary: linuxBinary,
              args: splitShellArgs(linuxArgs)
            };

      const res = await apiJSON<GuardExecResp>('/api/v1/guard/exec', {
        method: 'POST',
        body: JSON.stringify(payload)
      });

      const isPending = res.status === 'pending_approval';
      const detail = isPending
        ? `Escalated to Stage-3 Human Review Gate.\nApproval ID: ${res.approval_request_id || 'pending'}\nFrozen SHA-256: ${res.script_sha256 || ''}\nReason: ${res.reason || 'Requires operator approval'}`
        : `Exit Code: ${res.exit_code ?? 0} | MITM Packets Synced: ${res.traffic_synced ?? 0}\n\n${res.stdout || '(no output)'}`;

      appendLog({
        shell: 'linux',
        command: displayCmd,
        status: res.status || 'executed',
        output: detail,
        pendingApproval: isPending
      });
      onExecuted();
    } catch (e) {
      appendLog({
        shell: 'linux',
        command: displayCmd,
        status: 'denied',
        output: (e as Error).message
      });
    } finally {
      setBusy(false);
    }
  };

  const runPowerShellCmdlet = async (overrideCmd?: string) => {
    const raw = (overrideCmd ?? psCmd).trim();
    if (!raw || !workspaceId || busy) return;
    if (overrideCmd !== undefined) {
      setPsCmd(overrideCmd);
    }

    const parts = splitShellArgs(raw);
    const verb = (parts[0] || '').toLowerCase();

    if (verb === 'cls' || verb === 'clear' || verb === 'clear-host') {
      setLogs([]);
      return;
    }

    if (verb === 'help' || verb === 'get-help') {
      appendLog({
        shell: 'powershell',
        command: raw,
        status: 'ok',
        output: [
          'Built-In Atreyu PowerShell Studio Cmdlets (ROE-Enforced):',
          '  Get-AtreyuHealth             Show live container, mTLS 1.3 & schema posture',
          '  Get-AtreyuScope              List active Workspace ROE boundary rules',
          '  Get-AtreyuAssets             List discovered endpoints in Attack Surface',
          '  Get-AtreyuCases              List grouped CWE Vulnerability Cases',
          '  Get-AtreyuApprovals          List Stage-3 Human Review Gate tickets',
          '  Invoke-CaseGroup             Cluster Workspace findings by root-cause CWE',
          '  Invoke-KillChainSynthesis    Synthesize MITRE ATT&CK / OWASP Kill-Chains',
          '  Initialize-VampiDb           Seed VAmPI (:3001) SQLite tables via /createdb',
          '  Reset-DojoCoupon             Reset v2-Dojo (:3003) single-use coupon state',
          '  Invoke-WebRequest <url>      Send ROE-checked GET request via Packet Forge',
          '  Clear-Host (cls)             Clear terminal history'
        ].join('\n')
      });
      return;
    }

    setBusy(true);
    try {
      let data: unknown;
      if (verb === 'get-atreyuhealth') {
        data = await apiJSON('/api/v1/health');
      } else if (verb === 'get-atreyuscope') {
        data = await apiJSON(`/api/v1/workspaces/${workspaceId}/scope`);
      } else if (verb === 'get-atreyuassets') {
        data = await apiJSON(`/api/v1/workspaces/${workspaceId}/assets`);
      } else if (verb === 'get-atreyucases') {
        data = await apiJSON(`/api/v1/workspaces/${workspaceId}/cases`);
      } else if (verb === 'get-atreyuapprovals') {
        data = await apiJSON('/api/v1/approvals');
      } else if (verb === 'invoke-casegroup') {
        data = await apiJSON(`/api/v1/workspaces/${workspaceId}/cases/cluster`, { method: 'POST' });
        onExecuted();
      } else if (verb === 'invoke-killchainsynthesis') {
        data = await apiJSON(`/api/v1/workspaces/${workspaceId}/chains/synthesize`, {
          method: 'POST',
          body: JSON.stringify({ operation_id: operationId })
        });
        onExecuted();
      } else if (verb === 'initialize-vampidb') {
        data = await apiJSON(`/api/v1/workspaces/${workspaceId}/forge/replay`, {
          method: 'POST',
          body: JSON.stringify({
            operation_id: operationId,
            target_url: 'http://host.docker.internal:3001/createdb',
            method: 'GET'
          })
        });
        onExecuted();
      } else if (verb === 'reset-dojocoupon') {
        data = await apiJSON(`/api/v1/workspaces/${workspaceId}/forge/replay`, {
          method: 'POST',
          body: JSON.stringify({
            operation_id: operationId,
            target_url: 'http://host.docker.internal:3003/api/v2/coupons/reset',
            method: 'POST'
          })
        });
        onExecuted();
      } else if (verb === 'invoke-webrequest' || verb === 'iwr') {
        const targetUrl = parts[1];
        if (!targetUrl) {
          throw new Error('Usage: Invoke-WebRequest http://host.docker.internal:3000/...');
        }
        data = await apiJSON(`/api/v1/workspaces/${workspaceId}/forge/replay`, {
          method: 'POST',
          body: JSON.stringify({
            operation_id: operationId,
            target_url: targetUrl,
            method: 'GET'
          })
        });
        onExecuted();
      } else {
        throw new Error(`Unknown Studio cmdlet "${parts[0]}". Type "help" for available cmdlets, or switch to the Linux Sandbox tab for curl/nmap/dig/sh.`);
      }

      appendLog({
        shell: 'powershell',
        command: raw,
        status: 'ok',
        output: JSON.stringify(data, null, 2)
      });
    } catch (e) {
      appendLog({
        shell: 'powershell',
        command: raw,
        status: 'error',
        output: (e as Error).message
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="bento-2col">
      <section className="glass-island">
        <div className="island-header">
          <div>
            <div className="island-title">Guarded Sandbox CLI</div>
            <div className="island-subtitle">ROE-locked Linux runner (:9443 mTLS) &amp; PowerShell Studio cmdlets</div>
          </div>
        </div>

        <div className="segmented-bar">
          <button
            className={shellTab === 'linux' ? 'seg-btn active' : 'seg-btn'}
            onClick={() => setShellTab('linux')}
          >
            Linux Sandbox (atreyu-runner)
          </button>
          <button
            className={shellTab === 'powershell' ? 'seg-btn active' : 'seg-btn'}
            onClick={() => setShellTab('powershell')}
          >
            PowerShell Console (Studio)
          </button>
        </div>

        <div className="island-scroll">
          {shellTab === 'linux' ? (
            <div className="luxe-card">
              <div className="card-heading">Execute Inside Debian Sandbox (UID 10001)</div>
              <div className="muted-meta">
                Read-only rootfs · HTTP routes through :8788 MITM proxy · Active scans escalate to Review Gate
              </div>

              <label className="luxe-label">Allowlisted Binary</label>
              <select className="luxe-select" value={linuxBinary} onChange={(e) => setLinuxBinary(e.target.value)}>
                <option value="curl">curl (HTTP Probe via :8788 MITM)</option>
                <option value="nmap">nmap (Port/Service Scan — Stage-3 Gate)</option>
                <option value="dig">dig (DNS Lookup)</option>
                <option value="whois">whois (WHOIS Query)</option>
                <option value="nc">nc (Netcat Banner Check)</option>
                <option value="sh">sh (Inline Script — Stage-3 SHA-256 Gate)</option>
              </select>

              <label className="luxe-label">ROE Target Anchor (Host:Port or URL)</label>
              <input
                className="luxe-input"
                value={linuxTarget}
                onChange={(e) => setLinuxTarget(e.target.value)}
                placeholder="http://host.docker.internal:3003"
              />

              {linuxBinary === 'sh' ? (
                <>
                  <label className="luxe-label">Inline Shell Script (Frozen by SHA-256 for Review Gate)</label>
                  <textarea
                    className="luxe-textarea code-textarea"
                    rows={4}
                    value={linuxScript}
                    onChange={(e) => setLinuxScript(e.target.value)}
                  />
                </>
              ) : (
                <>
                  <label className="luxe-label">Command Arguments</label>
                  <input
                    className="luxe-input"
                    value={linuxArgs}
                    onChange={(e) => setLinuxArgs(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') runLinuxCommand();
                    }}
                  />
                </>
              )}

              <div className="action-row">
                <button className="btn btn-platinum" disabled={busy} onClick={runLinuxCommand}>
                  {busy ? 'Running...' : 'Execute in Sandbox'}
                </button>
                <button
                  className="btn"
                  onClick={() => {
                    setLinuxBinary('curl');
                    setLinuxTarget('http://host.docker.internal:3003');
                    setLinuxArgs('-sS -i http://host.docker.internal:3003/assets/dojo-bundle.js');
                  }}
                >
                  Preset: Dojo JS
                </button>
                <button
                  className="btn"
                  onClick={() => {
                    setLinuxBinary('nmap');
                    setLinuxTarget('host.docker.internal:3000');
                    setLinuxArgs('-sT -Pn -p 3000 host.docker.internal');
                  }}
                >
                  Preset: Nmap :3000
                </button>
              </div>
            </div>
          ) : (
            <div className="luxe-card">
              <div className="card-heading">Atreyu PowerShell Studio Console</div>
              <div className="muted-meta">
                Safe browser-native PowerShell cmdlets for Atreyu APIs &amp; lab helpers (host Windows OS remains isolated)
              </div>

              <label className="luxe-label">PS Atreyu&gt; Command</label>
              <input
                className="luxe-input"
                value={psCmd}
                onChange={(e) => setPsCmd(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') runPowerShellCmdlet();
                }}
                placeholder="Type a cmdlet or 'help'..."
              />

              <div className="action-row">
                <button className="btn btn-platinum" disabled={busy} onClick={() => runPowerShellCmdlet()}>
                  {busy ? 'Running...' : 'Run Cmdlet'}
                </button>
                <button className="btn" onClick={() => runPowerShellCmdlet('help')}>help</button>
                <button className="btn" onClick={() => runPowerShellCmdlet('Get-AtreyuHealth')}>Health</button>
                <button className="btn" onClick={() => runPowerShellCmdlet('Initialize-VampiDb')}>Init VAmPI DB</button>
                <button className="btn" onClick={() => runPowerShellCmdlet('Reset-DojoCoupon')}>Reset Coupon</button>
              </div>
            </div>
          )}
        </div>
      </section>

      <section className="glass-island">
        <div className="island-header">
          <div>
            <div className="island-title">Terminal Output Stream</div>
            <div className="island-subtitle">{logs.length} recorded commands in session</div>
          </div>
          <button className="btn" onClick={() => setLogs([])}>Clear</button>
        </div>
        <div className="island-scroll">
          {logs.length === 0 && (
            <div className="subtle-text">
              Run a Linux Sandbox tool (curl, nmap, dig, whois, sh) or a PowerShell Studio cmdlet on the left to view live output here.
            </div>
          )}
          {logs.map((entry) => (
            <div key={entry.id} className="luxe-card">
              <div className="card-head">
                <span className="capsule capsule-silver">
                  {entry.shell === 'linux' ? 'linux@atreyu-runner' : 'PS Atreyu>'} {entry.command}
                </span>
                <span
                  className={
                    entry.status === 'denied' || entry.status === 'error' || entry.pendingApproval
                      ? 'capsule capsule-rose'
                      : 'capsule capsule-mint'
                  }
                >
                  {entry.status}
                </span>
              </div>
              <pre className="code-well">{entry.output}</pre>
              {entry.pendingApproval && (
                <div className="action-row">
                  <button className="btn btn-danger-soft" onClick={onOpenApprovals}>
                    Open Review Gate to Approve
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>
      </section>
    </div>
  );
};
