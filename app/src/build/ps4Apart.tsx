// Build's step for a PS4 update by itself: with its game's finished .pkg it becomes a package of its own (core `update_for`).

import { useEffect, useRef } from "react";

import { api, errorText, pick, type Inspection } from "../api";
import { dirname, isNetwork } from "../common";
import { gameTitle, msg, useMessages } from "../i18n";
import { Icon } from "../icons";
import { defineStep, type BuildCtx } from "./steps";

interface ApartState {
  game: string | null;
  info: Inspection | null;
  error: string | null;
}

const none: ApartState = { game: null, info: null, error: null };

// One object per source: effects keyed on `ins` don't rerun at each fold.
const folded = new WeakMap<Inspection, Inspection>();
function asApart(ins: Inspection): Inspection {
  const own = folded.get(ins) ?? { ...ins, patch: false };
  folded.set(ins, own);
  return own;
}

function Body({ ctx, state, set }: { ctx: BuildCtx; state: ApartState; set: (p: Partial<ApartState>) => void }) {
  const m = useMessages();
  const t = m.build;
  const { game, info, error } = state;
  const choose = async () => {
    const path = await pick({ directory: false, title: t.ps4ApartPick, extensions: ["pkg"], start: dirname(game ?? ctx.source!) });
    if (path !== null) set({ game: path, info: null, error: null });
  };
  // Picked, or a reopened job's: only the latest one's answer lands.
  const now = useRef<string | null>(null);
  useEffect(() => {
    now.current = game;
    if (!game || info || error || isNetwork(game)) return;
    api
      .inspect(game)
      .then((got) => now.current === game && set({ info: got }))
      .catch((e) => now.current === game && set({ error: errorText(e) }));
    return () => void (now.current = null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [game]);
  return (
    <div className="field">
      <div className="row">
        <span className="out-box path grow">{game ?? <span className="muted">{t.ps4ApartNone}</span>}</span>
        <button type="button" className="small" onClick={() => void choose()}>
          <Icon name="folder" />
          {game ? m.wbPatch.changeBase : m.common.pickButton}
        </button>
        {game && (
          <button type="button" className="small danger" onClick={() => set(none)}>
            {t.wbRemove}
          </button>
        )}
      </div>
      {info && <p className="muted">{t.ps4UpdateLine(gameTitle(info.title_names, info.title_name) ?? info.title_id ?? "", info.version ?? "")}</p>}
      <p className="muted">{t.ps4ApartHint}</p>
    </div>
  );
}

export const ps4ApartStep = defineStep<ApartState>({
  id: "ps4apart",
  title: () => msg().build.ps4ApartTitle,
  initial: none,
  // After the whole-game switch, which makes the source a game.
  available: (c) => !!c.source && !isNetwork(c.source) && c.ins?.ps4_kind === "patch",
  context: (c, s) => (s.game ? { ins: asApart(c.ins!), apart: true } : {}),
  onSource: () => none,
  fromRequest: (r) => ({ ...none, game: r.update_for ?? null }),
  Body,
  request: (_c, s, req) => (s.game ? { ...req, update_for: s.game } : req),
  summary: (c, s) => (s.game && s.info ? [{ text: msg().build.ps4ApartSummary(c.ins!.version ?? "") }] : []),
  findings(c, s) {
    const m = msg();
    if (!s.game) return [];
    if (isNetwork(s.game)) return [m.wbPatch.onDevice];
    if (s.error) return [s.error];
    if (!s.info) return [m.wbCheck.running];
    if (s.info.ps4_kind !== "game" || s.info.kind !== "pkg") return [m.build.ps4ApartNotGame];
    if (s.info.title_id !== c.ins!.title_id) return [m.wbPatch.otherGame(s.info.title_id ?? "", c.ins!.title_id ?? "")];
    if (s.info.version && c.ins!.version && s.info.version >= c.ins!.version) return [m.build.ps4ApartHasIt(s.info.version)];
    return [];
  },
});
