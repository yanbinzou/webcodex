import type { ReactNode } from "react";
import { useConnectionsTools } from "../../i18n/connections-tools";
import type { TunnelConnection } from "../../models/connections-tools";
import { defaultClaudeProfile } from "./gemini-status";
import { CloudflareConnectionCard } from "./CloudflareConnectionCard";
import type { DesktopState } from "../../models/topology";

interface Props {
  state: DesktopState;
  profiles: TunnelConnection[];
  preparation?: ReactNode;
  busy: boolean;
  preparing: boolean;
  canStart: boolean;
  onPrepare: (profile: TunnelConnection | null) => void;
  onNamed: () => void;
  onRepair: () => void;
  onRestartServer?: () => void;
  onEdit: (profile: TunnelConnection) => void;
  onDelete: (profile: TunnelConnection) => void;
}

export function ClaudeConnections({ profiles, preparation, busy, preparing, canStart, onPrepare, onNamed, onRepair, onRestartServer, onEdit, onDelete }: Props) {
  const c = useConnectionsTools();
  const selected = defaultClaudeProfile(profiles);
  return <section className="claude-connection" aria-labelledby="claude-heading">
    <header className="workspace-section-heading">
      <div>
        <h2 id="claude-heading" tabIndex={-1}>{c("connectClaude")}</h2>
        <p className="field-help">{c("claudeSetupHelp")}</p>
      </div>
    </header>
    {preparation ?? <>
      {preparing && <p role="status">{c("preparingConnection")}</p>}
      {!selected && <button type="button" className="primary-button" disabled={busy} onClick={onNamed}>{c("connectClaude")}</button>}
      {selected && <CloudflareConnectionCard
        profile={selected} audience="claude" canStart={canStart} busy={busy} onEdit={() => onEdit(selected)} onDelete={() => onDelete(selected)}
        onRepair={onRepair} onRestartServer={onRestartServer} onEnableRegistration={() => onPrepare(selected)} />}
    </>}
    <div className="connection-guide" aria-label={c("claudeSteps")}>
      <h3>{c("claudeSteps")}</h3>
      <p>{c("claudeInstructions")}</p>
    </div>
  </section>;
}
