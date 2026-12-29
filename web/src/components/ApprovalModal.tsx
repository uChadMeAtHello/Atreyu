import React, { useEffect, useState } from 'react';
import { apiJSON } from '../api';

interface ApprovalModalProps {
  approvalId: string;
  onClose: () => void;
  onDecided: () => void;
}

interface BlobResponse {
  approval_id: string;
  status: string;
  command_preview: string;
  script_sha256: string;
  payload_text: string;
  payload_hex: string;
}

export const ApprovalModal: React.FC<ApprovalModalProps> = ({
  approvalId,
  onClose,
  onDecided
}) => {
  const [blob, setBlob] = useState<BlobResponse | null>(null);
  const [viewMode, setViewMode] = useState<'source' | 'hex'>('source');
  const [reason, setReason] = useState('Verified cryptographic snapshot');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');

  useEffect(() => {
    apiJSON<BlobResponse>(`/api/v1/approvals/${approvalId}/blob`)
      .then(setBlob)
      .catch((e: Error) => setErr(e.message));
  }, [approvalId]);

  const submitDecision = async (approve: boolean) => {
    setBusy(true);
    setErr('');
    try {
      await apiJSON(`/api/v1/approvals/${approvalId}/decide`, {
        method: 'POST',
        body: JSON.stringify({ approve, reason })
      });
      onDecided();
      onClose();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="glass-backdrop" onClick={onClose}>
      <div className="glass-modal" onClick={(e) => e.stopPropagation()}>
        <div className="island-header">
          <div>
            <div className="island-title">Action Verification</div>
            <div className="island-subtitle">Immutable SHA-256 snapshot frozen in memory</div>
          </div>
          <button className="btn" onClick={onClose}>Close</button>
        </div>

        <div className="island-scroll">
          {err && <div className="capsule capsule-rose">{err}</div>}
          {!blob ? (
            <div className="subtle-text">Loading snapshot...</div>
          ) : (
            <>
              <div className="luxe-card">
                <div className="muted-meta">Command</div>
                <div className="card-heading">{blob.command_preview}</div>
                <div className="muted-meta">SHA-256 Digest · {blob.script_sha256}</div>
              </div>

              <div className="action-row">
                <button
                  className={viewMode === 'source' ? 'btn btn-platinum' : 'btn'}
                  onClick={() => setViewMode('source')}
                >
                  Source View
                </button>
                <button
                  className={viewMode === 'hex' ? 'btn btn-platinum' : 'btn'}
                  onClick={() => setViewMode('hex')}
                >
                  Hexadecimal
                </button>
              </div>

              <label className="luxe-label">Frozen Payload</label>
              <pre className="code-well">
                {viewMode === 'source' ? blob.payload_text : blob.payload_hex}
              </pre>

              <label className="luxe-label">Audit Note</label>
              <input
                className="luxe-input"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
              />

              <div className="action-row">
                <button
                  disabled={busy}
                  className="btn btn-platinum"
                  onClick={() => submitDecision(true)}
                >
                  Approve &amp; Execute
                </button>
                <button
                  disabled={busy}
                  className="btn btn-danger-soft"
                  onClick={() => submitDecision(false)}
                >
                  Decline
                </button>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
