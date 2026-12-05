// The rail (navigation) and the top bar (title, search, assistant, theme,
// account). Both stay out of the way: the rail is icons until hovered or
// pinned, and the top bar holds only what is used on every screen.
import { useEffect, useRef, useState } from "react";

import { isDemo } from "../api/client";
import { ASSISTANT_STAGE, assistant, useAssistant } from "../app/assistant";
import { useActiveAlarms } from "../app/liveAlarms";
import { countTitle, menuCount, waitingToDecide } from "../app/menuCount";
import { useResource } from "../api/client";
import type { AlarmSuppression } from "../api/types";
import { nav, useLocation } from "../app/nav";
import { views } from "../app/registry";
import { useSession } from "../app/session";
import { personas, type Persona } from "../demo/personas";
import { Avatar } from "../ui/avatar";
import { Icon } from "../ui/Icon";
import { PictureDialog } from "../views/admin/people/PictureDialog";
import { TwoStepDialog } from "./TwoStep";
import { setDensity, setTheme, useDensity, useTheme } from "./theme";

const pinKey = "openvibes.v2.rail.pinned";


/** Counts beside Compliance, Alarms, Alarm suppressions and Vulnerabilities, for what the user may see. */
function useMenuCounts(): Partial<Record<string, string>> {
  const { can } = useSession();
  const alarms = useActiveAlarms();
  // The lists' own totals (#580): failing checks and open CVEs, so the
  // menu and the list it opens show the same number.
  const checks = useResource<{ total: number }>(can("compliance.read") ? "/api/v1/compliance-list?limit=1" : null);
  const vulns = useResource<{ total: number }>(can("vulnerabilities.read") ? "/api/v1/vulnerability-list?limit=1" : null);
  const waiting = useResource<{ items: AlarmSuppression[] }>(can("alarms.suppressions.approve") ? "/api/v1/alarm-suppressions?state=waiting" : null);
  return {
    "/alarm-suppressions": waitingToDecide(waiting.data?.items),
    "/alarms": can("alarms.read") ? menuCount(alarms?.count, alarms?.more) : undefined,
    "/compliance": menuCount(checks.data?.total),
    "/vulnerabilities": menuCount(vulns.data?.total),
  };
}

export function Rail({ canView }: { canView: (path: string) => boolean }) {
  const { view } = useLocation();
  /** The rail item stays current on the view's own sub-pages (/settings/roles/…). */
  const here = (item: (typeof views)[number]) => view === item.path || (item.prefix !== undefined && view.startsWith(item.prefix));
  const counts = useMenuCounts();
  const [pinned, setPinned] = useState(() => { try { return localStorage.getItem(pinKey) === "true"; } catch { return false; } });
  const groups = ["Investigate", "Operate", "Admin", "Help"] as const;
  // On a phone the bar holds the Investigate views with short labels; the
  // rest are under More, so no destination is an unlabeled icon (#85).
  const secondary = views.filter((item) => (item.group !== "Investigate" || item.phoneMore) && canView(item.path));
  const [more, setMore] = useState(false);
  const moreRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!more) return;
    const close = (event: MouseEvent) => { if (!moreRef.current?.contains(event.target as Node)) setMore(false); };
    window.addEventListener("mousedown", close);
    return () => window.removeEventListener("mousedown", close);
  }, [more]);
  const base = import.meta.env.BASE_URL;
  return (
    <nav className={pinned ? "rail rail--pinned" : "rail"} aria-label="Main">
      <a className="rail__brand" href={nav.href("/")} onClick={(event) => { event.preventDefault(); nav.view("/"); }} aria-label="OpenVIBES home">
        <img className="rail__mark" src={`${base}brand/openvibes-mark.svg`} alt="" />
        <img className="rail__wordmark rail__wordmark--light" src={`${base}brand/openvibes-wordmark-light.svg`} alt="" />
        <img className="rail__wordmark rail__wordmark--dark" src={`${base}brand/openvibes-wordmark-dark.svg`} alt="" />
      </a>
      <div className="rail__groups">
        {groups.map((group) => {
          const items = views.filter((item) => item.group === group && canView(item.path));
          if (items.length === 0) return null;
          return (
            <div key={group} className={group === "Investigate" ? "rail__group" : "rail__group rail__group--secondary"}>
              <div className="rail__heading">{group}</div>
              {items.map((item) => (
                <a key={item.path} className={item.phoneMore ? "rail__item rail__item--phone-more" : "rail__item"} href={nav.href(item.path)} aria-label={item.label} aria-describedby={counts[item.path] ? `count-${item.icon}` : undefined} aria-current={here(item) ? "page" : undefined}
                  onClick={(event) => { if (event.metaKey || event.ctrlKey) return; event.preventDefault(); nav.view(item.path); }}>
                  <Icon name={item.icon} size={19} />
                  {counts[item.path] && <span className={item.path === "/alarms" ? "rail__count rail__count--bad" : "rail__count"} id={`count-${item.icon}`} title={countTitle(item.path, counts[item.path] ?? "", item.label)} aria-label={countTitle(item.path, counts[item.path] ?? "", item.label)}>{counts[item.path]}</span>}
                  <span className="rail__label">{item.label}</span>
                  <span className="rail__short" aria-hidden="true">{item.short ?? item.label}</span>
                  <span className="rail__tip" aria-hidden="true">{item.label}</span>
                </a>
              ))}
            </div>
          );
        })}
        {secondary.length > 0 && (
          <div className="rail__more menu" ref={moreRef}>
            <button type="button" className="rail__item" aria-haspopup="menu" aria-expanded={more} aria-label="More"
              aria-current={secondary.some(here) ? "page" : undefined} onClick={() => setMore((m) => !m)}>
              <Icon name="more" size={19} />
              <span className="rail__short" aria-hidden="true">More</span>
            </button>
            {more && (
              <div className="menu__pop rail__more-pop" role="menu">
                {secondary.map((item) => (
                  <a key={item.path} role="menuitem" className="menu__item" href={nav.href(item.path)} aria-current={here(item) ? "page" : undefined}
                    onClick={(event) => { setMore(false); if (event.metaKey || event.ctrlKey) return; event.preventDefault(); nav.view(item.path); }}>
                    <Icon name={item.icon} size={15} /> {item.label}
                  </a>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
      <button type="button" className="rail__item rail__pin" aria-pressed={pinned} onClick={() => setPinned((p) => { try { localStorage.setItem(pinKey, String(!p)); } catch { /* per viewer */ } return !p; })}>
        <Icon name="pin" size={17} /><span className="rail__label">{pinned ? "Unpin menu" : "Keep menu open"}</span>
      </button>
    </nav>
  );
}

export function TopBar({ title, onPalette, onLogout, onChangePassword, persona, onPersona, onHelp }: {
  title: string;
  onPalette: () => void;
  onLogout: () => void;
  onChangePassword: () => void;
  persona: Persona | undefined;
  onPersona: (persona: Persona) => void;
  onHelp: () => void;
}) {
  const { session, can } = useSession();
  const { open } = useAssistant();
  const theme = useTheme();
  const density = useDensity();
  const [menu, setMenu] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!menu) return;
    const close = (event: MouseEvent) => { if (!menuRef.current?.contains(event.target as Node)) setMenu(false); };
    window.addEventListener("mousedown", close);
    return () => window.removeEventListener("mousedown", close);
  }, [menu]);
  const nextTheme = theme === "dark" ? "light" : theme === "light" ? "system" : "dark";
  const [picturing, setPicturing] = useState(false);
  const [twoStep, setTwoStep] = useState(false);
  // Password sign-in only: single sign-on leaves the second step to the identity provider.
  const password = session?.authentication_method === "local_password";

  return (
    <header className="topbar">
      <div className="topbar__title">{title}</div>
      <button type="button" className="topbar__search" aria-label="Search or jump to" onClick={onPalette}>
        <Icon name="search" size={15} />
        <span className="grow">Search or jump to…</span>
        <span className="kbd">Ctrl</span><span className="kbd">K</span>
      </button>
      <div className="topbar__actions">
        {isDemo() && <span className="badge badge--warn demo-badge" title="All data is synthetic and lives in your browser">Demo data</span>}
        {can("assistant.use") && (
          <button type="button" className={open ? "button button--small assistant-toggle assistant-toggle--on" : "button button--small assistant-toggle"} aria-pressed={open} onClick={() => assistant.toggle()} title={`Assistant, ${ASSISTANT_STAGE} (Ctrl+J)`}>
            <Icon name="sparkles" size={15} /> Assistant
          </button>
        )}
        <button type="button" className="icon-button" onClick={() => setTheme(nextTheme)} aria-label={`Theme: ${theme}. Switch to ${nextTheme}`} title={`Theme: ${theme}`}>
          <Icon name={theme === "dark" ? "moon" : theme === "light" ? "sun" : "monitor"} size={17} />
        </button>
        <button type="button" className="icon-button" onClick={onHelp} aria-label="Keyboard shortcuts" title="Keyboard shortcuts (?)"><Icon name="help" size={17} /></button>
        <div className="menu" ref={menuRef}>
          <button type="button" className="avatar" aria-haspopup="menu" aria-expanded={menu} onClick={() => setMenu((m) => !m)} aria-label="Account">{session && <Avatar userId={session.principal.id} name={session.principal.display_name} picture={session.principal.picture} />}</button>
          {menu && (
            <div className="menu__pop" role="menu">
              <div className="menu__who">
                <strong>{session?.principal.display_name}</strong>
                <span className="subtle">{session?.principal.username ?? session?.principal.id}</span>
              </div>
              {persona && (
                <div className="menu__section">
                  <div className="section-title">View the demo as</div>
                  {personas.map((p) => (
                    <button key={p} type="button" role="menuitemradio" aria-checked={p === persona} className="menu__item" onClick={() => { onPersona(p); setMenu(false); }}>
                      {p === persona ? <Icon name="check" size={14} /> : <span style={{ width: 14 }} />} {p.replace("_", " ")}
                    </button>
                  ))}
                </div>
              )}
              <button type="button" role="menuitemcheckbox" aria-checked={density === "compact"} className="menu__item" onClick={() => setDensity(density === "compact" ? "comfortable" : "compact")}>
                {density === "compact" ? <Icon name="check" size={14} /> : <span style={{ width: 14 }} />} Compact rows
              </button>
              <button type="button" role="menuitem" className="menu__item" onClick={() => { setMenu(false); setPicturing(true); }}><Icon name="user" size={14} /> Change picture</button>
              {!persona && <button type="button" role="menuitem" className="menu__item" onClick={() => { setMenu(false); onChangePassword(); }}><Icon name="access" size={14} /> Change password</button>}
              {!persona && password && <button type="button" role="menuitem" className="menu__item" onClick={() => { setMenu(false); setTwoStep(true); }}><Icon name="access" size={14} /> Two-step sign-in</button>}
              {!persona && <button type="button" role="menuitem" className="menu__item" onClick={onLogout}><Icon name="logout" size={14} /> Sign out</button>}
            </div>
          )}
        </div>
      </div>
      {twoStep && <TwoStepDialog onClose={() => setTwoStep(false)} />}
      {picturing && session && <PictureDialog userId={session.principal.id} name={session.principal.display_name} hasPicture={!!session.principal.picture} onClose={() => setPicturing(false)} />}
    </header>
  );
}

const shortcuts: readonly [string, string][] = [
  ["Ctrl K", "Search and commands"],
  ["Ctrl J", "Open or close the assistant"],
  ["/", "Filter the current list"],
  ["j / k", "Move through a list"],
  ["Enter", "Open the selected row"],
  ["x", "Select the row (bulk actions)"],
  ["Esc", "Close the top panel"],
  ...views.map((view) => [view.keys, `Go to ${view.label}`] as [string, string]),
  ["?", "This list"],
];

export function ShortcutHelp({ onClose }: { onClose: () => void }) {
  return (
    <div className="palette-backdrop" onMouseDown={onClose}>
      <div className="palette shortcuts" role="dialog" aria-modal="true" aria-label="Keyboard shortcuts" onMouseDown={(event) => event.stopPropagation()}
        onKeyDown={(event) => { if (event.key === "Escape") onClose(); }}>
        <div className="row row--between shortcuts__head"><h2>Keyboard shortcuts</h2><button type="button" className="icon-button" autoFocus aria-label="Close" onClick={onClose}><Icon name="close" size={16} /></button></div>
        <dl className="shortcuts__list">
          {shortcuts.map(([keys, label]) => (
            <div key={keys + label}><dt>{keys.split(" ").map((k) => <span key={k} className="kbd">{k}</span>)}</dt><dd>{label}</dd></div>
          ))}
        </dl>
      </div>
    </div>
  );
}
