// Settings › Enrollment: adding hosts, and the enrollment tokens they use.
import { useState } from "react";

import { type ApiError, isDemo, useResource } from "../../../api/client";
import type { AgentCommand, EnrollmentToken } from "../../../api/types";
import { nav, useLocation, useTopPanel } from "../../../app/nav";
import { useSession } from "../../../app/session";
import { tokenState, tokenUsable } from "../../../panels/admin/tokens";
import { DataTable } from "../../../ui/DataTable";
import { Icon } from "../../../ui/Icon";
import { Segmented } from "../../../ui/Segmented";
import { ViewHeader } from "../../../ui/ViewHeader";
import { Ago, Empty, ErrorBox, Loading } from "../../../ui/bits";
import { matches } from "../../../ui/table";
import { toast } from "../../../ui/toast";

/** The demo has no platform to build the install package from. */
function downloadDemoPackage() {
  const url = URL.createObjectURL(new Blob(["Demo: the real package is a zip that installs the agent on Linux and Windows.\n"], { type: "text/plain" }));
  const link = Object.assign(document.createElement("a"), { href: url, download: "openvibes-agent-install.txt" });
  link.click();
  URL.revokeObjectURL(url);
}

const ADDRESS_KEY = "openvibes.v2.enroll.address";
const savedAddress = () => { try { return localStorage.getItem(ADDRESS_KEY); } catch { return null; } };

/** An install line as shown: its key holds the standing token, so it is copied, never shown. */
export const masked = (line: string) => line.replace(/[\w-]{80,}/, "••••••••");

export function Enrollment() {
  const { can } = useSession();
  const { params } = useLocation();
  const tokens = useResource<{ items: EnrollmentToken[] }>("/api/v1/enrollment-tokens");
  const top = useTopPanel();
  const all = tokens.data?.items ?? [];
  // Expired, used-up and revoked tokens pile up (each short-lived token
  // stays listed), so only the ones a host can still use show by default.
  const showAll = params.get("all") === "true";
  const hidden = all.filter((t) => !tokenUsable(t)).length;
  const rows = all.filter((t) => (showAll || tokenUsable(t)) && matches([t.label, t.token_id], params.get("q") ?? ""));
  return (
    <div className="view">
      <ViewHeader title="Enrollment" count={rows.length} refresh="/api/v1/enrollment-tokens" placeholder="Filter tokens…"
        chips={[{ label: "Show expired and revoked", param: "all", value: "true", count: hidden }]}
        actions={can("tokens.manage") && (<>
          <button type="button" className="button button--primary" onClick={() => nav.open({ kind: "enrollment-token", id: "new" }, true)}><Icon name="plus" size={15} /> New token</button>
        </>)} />
      {can("tokens.installer") && all.some((t) => t.standing && !t.revoked) && <AddHost />}
      {tokens.error ? <div className="view-pad"><ErrorBox error={tokens.error} /></div> : !tokens.data ? <Loading /> : rows.length === 0 ? (
        <Empty icon="enrollment" title={all.length === 0 ? "No enrollment tokens" : "No usable enrollment tokens"}>
          {all.length === 0 ? "Create one to let new hosts enroll." : `${hidden} expired or revoked ${hidden === 1 ? "token is" : "tokens are"} hidden. Run openvibes-admin agent command to create the standing token.`}
        </Empty>
      ) : (
        <DataTable label="Enrollment tokens" rows={rows} rowKey={(t) => t.token_id}
          onOpen={(t) => nav.open({ kind: "enrollment-token", id: t.token_id }, true)}
          isOpen={(t) => top?.kind === "enrollment-token" && top.id === t.token_id}
          defaultSort={{ key: "created", direction: "desc" }}
          columns={[
            { key: "label", header: "Label", sort: (t) => t.label, render: (t) => <div className="cell-two"><span>{t.label ?? "Unlabelled"}</span><span className="mono subtle">{t.token_id}</span></div> },
            { key: "state", header: "State", width: "110px", sort: (t) => tokenState(t).label, render: (t) => { const s = tokenState(t); return <span className={`badge badge--${s.tone}`}>{s.label}</span>; } },
            { key: "uses", header: "Uses", width: "110px", sort: (t) => (t.standing ? 0 : t.uses / t.max_uses), render: (t) => t.standing
              ? <span className="num subtle">{t.uses} / no limit</span>
              : <span className="row"><span className="meter"><span style={{ width: `${Math.min(100, (t.uses / t.max_uses) * 100)}%` }} /></span><span className="num subtle">{t.uses}/{t.max_uses}</span></span> },
            { key: "expires", header: "Expires", width: "130px", sort: (t) => (t.standing ? "9999" : t.expires_at), render: (t) => <span className="subtle">{t.standing ? "Never" : <Ago value={t.expires_at} />}</span> },
            { key: "created", header: "Created", width: "130px", hideBelow: 800, sort: (t) => t.created_at, render: (t) => <span className="subtle"><Ago value={t.created_at} /></span> },
          ]} />
      )}
    </div>
  );
}

/** Adding hosts (#747): the install package, or a line to paste, both for
 * Linux and Windows. Both carry the standing token. */
function AddHost() {
  const command = useResource<AgentCommand>("/api/v1/agent-command");
  return <AddHostBody command={command.data} error={command.error} />;
}

export function AddHostBody({ command, error, open = false }: { command: AgentCommand | undefined; error?: ApiError | undefined; open?: boolean }) {
  const [cli, setCli] = useState(open);
  const [chosen, setChosen] = useState(savedAddress);
  const addresses = command?.addresses ?? [];
  const via = addresses.find((a) => a.address === chosen) ?? addresses[0];
  const choose = (address: string) => {
    setChosen(address);
    try { localStorage.setItem(ADDRESS_KEY, address); } catch { /* per-viewer convenience only */ }
  };
  return (
    <section className="view-pad stack" aria-labelledby="add-host">
      <h2 id="add-host" className="section-title">Add a host</h2>
      {error && <ErrorBox error={error} />}
      {command && via && (
        <>
          <div className="row row--wrap">
            <span>Agents connect to</span>
            {addresses.length > 1
              ? <Segmented label="Agents connect to" value={via.address} onChange={choose} options={addresses.map(({ address }) => ({ value: address, label: address }))} />
              : <strong className="num">{via.address}</strong>}
            <span className="subtle">Keep this address fixed: agents stop connecting if it changes.</span>
          </div>
          <div className="row row--wrap">
            {isDemo()
              ? <button type="button" className="button button--primary" onClick={downloadDemoPackage}><Icon name="download" size={15} /> Download install package</button>
              : <a className="button button--primary" href={`/api/v1/agent-package?address=${encodeURIComponent(via.address)}`} download><Icon name="download" size={15} /> Download install package</a>}
            <button type="button" className="button" aria-expanded={cli} onClick={() => setCli(!cli)}><Icon name="copy" size={15} /> CLI install</button>
            <span className="subtle">{worksOn(command, via.windows !== null)}</span>
          </div>
          {cli && (
            <>
              <InstallLine os="Linux" line={via.linux} />
              {via.windows && <InstallLine os="Windows PowerShell" line={via.windows} />}
            </>
          )}
        </>
      )}
    </section>
  );
}

/** Which systems the two buttons serve. */
function worksOn(command: AgentCommand, windowsLine: boolean) {
  if (!windowsLine) return "Linux only: Windows agents need rule distribution port 18424.";
  const systems = command.package_windows ? "Both work on Linux and Windows." : "The package is for Linux, CLI install also for Windows.";
  return command.agent_version ? `${systems} The package needs no internet.` : systems;
}

function InstallLine({ os, line }: { os: string; line: string }) {
  return (
    <div className="install-line">
      <span>{os}</span>
      <code className="mono">{masked(line)}</code>
      <button type="button" className="button" aria-label={`Copy the ${os} line`}
        onClick={() => { void navigator.clipboard?.writeText(line); toast(`${os} line copied`); }}>
        <Icon name="copy" size={15} /> Copy
      </button>
    </div>
  );
}
