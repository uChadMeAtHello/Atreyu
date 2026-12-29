import React, { useState } from 'react';

export interface PaletteCommand {
  id: string;
  label: string;
  shortcut?: string;
  run: () => void;
}

interface CommandPaletteProps {
  commands: PaletteCommand[];
  onClose: () => void;
}

export const CommandPalette: React.FC<CommandPaletteProps> = ({ commands, onClose }) => {
  const [query, setQuery] = useState('');

  const filtered = commands.filter((c) =>
    c.label.toLowerCase().includes(query.toLowerCase())
  );

  return (
    <div className="glass-backdrop" onClick={onClose}>
      <div className="glass-modal" onClick={(e) => e.stopPropagation()}>
        <div className="island-header">
          <div className="island-title">Quick Actions</div>
          <button className="btn" onClick={onClose}>Esc</button>
        </div>
        <div className="island-scroll">
          <input
            autoFocus
            className="luxe-input"
            placeholder="Jump to view or trigger export..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Escape') onClose();
              if (e.key === 'Enter' && filtered.length > 0) {
                filtered[0].run();
                onClose();
              }
            }}
          />
          <div className="dock-section">
            {filtered.map((cmd) => (
              <button
                key={cmd.id}
                className="dock-item"
                onClick={() => {
                  cmd.run();
                  onClose();
                }}
              >
                <span>{cmd.label}</span>
                {cmd.shortcut && <span className="count-pill">{cmd.shortcut}</span>}
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
