// Build's Apply update step: an update, picked or found beside the game, merged into the source (core `patch_base`):
// a PS4 one (.pkg or folder) into a PS4 .pkg, folder or image, a PS5 one (folder) into a folder or image.
// Or, for a PS4 FPKG, made a package of its own once the game's is there (core `update_for`; the job after it).

import { useEffect, useRef } from "react";

import { getNaming } from "../naming";
import { getPrefs, setPrefs, usePrefs } from "../prefs";
import { withVersion } from "../target";
import { Toggle } from "./fields";
import { api, errorText, pick, type Inspection } from "../api";
import { basename, dirname, isNetwork, joinPath } from "../common";
import { gameTitle, msg, useMessages } from "../i18n";
import { Icon } from "../icons";
import { defineStep, type BuildCtx } from "./steps";

export interface UpdateState {
  update: string | null;
  info: Inspection | null;
  error: string | null;
  /** The one beside the game was offered: once per source, so Remove keeps it out. */
  offered: boolean;
  /** `update` is the one beside the game, not a pick. */
  found: boolean;
}

const none: UpdateState = { update: null, info: null, error: null, offered: false, found: false };

function Body({ ctx, state, set }: { ctx: BuildCtx; state: UpdateState; set: (p: Partial<UpdateState>) => void }) {
  const m = useMessages();
  const t = m.build;
  const { updateApart } = usePrefs();
  const picked = useRef<string | null>(null);
  const choose = async () => {
    const start = dirname(state.update ?? ctx.source!);
    const path = await pick(
      ctx.ins!.ps4_kind
        ? { directory: false, folderToo: true, title: t.ps4UpdatePickTitle, extensions: ["pkg"], start }
        : { directory: true, title: t.ps5UpdatePickTitle, start },
    );
    if (path !== null) await use(path, false);
  };
  const use = async (path: string, found: boolean) => {
    picked.current = path;
    set({ update: path, info: null, error: null, offered: true, found });
    try {
      const got = await api.inspect(path);
      if (picked.current === path) set({ info: got });
    } catch (e) {
      // An older pick's late answer: dropped.
      if (picked.current === path) set({ error: errorText(e) });
    }
  };
  // Gone with its source: a late answer isn't the next one's.
  useEffect(() => () => void (picked.current = null), []);
  const beside = ctx.ins?.update_beside ?? null;
  useEffect(() => {
    if (beside && !state.offered && getPrefs().autoMergeUpdate) void use(beside, true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [beside, state.offered]);
  const i = state.info;
  return (
    <div className="field">
      <div className="row">
        <span className="out-box path grow">{state.update ?? <span className="muted">{t.ps4UpdateNone}</span>}</span>
        <button type="button" className="small" onClick={() => void choose()}>
          <Icon name="folder" />
          {state.update ? m.wbPatch.changeBase : m.common.pickButton}
        </button>
        {state.update && (
          <button type="button" className="small danger" onClick={() => ((picked.current = null), set({ ...none, offered: true }))}>
            {t.wbRemove}
          </button>
        )}
      </div>
      {(i || state.found) && (
        <p className="muted">
          {i && t.ps4UpdateLine(gameTitle(i.title_names, i.title_name) ?? i.title_id ?? "", i.version ?? "")}
          {i && state.found && " · "}
          {state.found && t.ps4UpdateFound}
        </p>
      )}
      {state.update && (ctx.merging || ctx.updateLater) && ctx.ins?.ps4_kind === "game" && ctx.format === "pkg" && (
        <>
          <Toggle label={t.ps4UpdateApart} checked={updateApart} onChange={(on) => setPrefs({ updateApart: on })} />
          <p className="muted">{t.ps4UpdateApartHint}</p>
        </>
      )}
    </div>
  );
}

/** Core's `Inspection.update_beside` rule. */
function takesUpdate(ins: Inspection): boolean {
  if (ins.patch || ins.additional_content || ins.archive) return false;
  if (ins.ps4_kind) return ins.ps4_kind === "game";
  return ins.kind !== "pkg" && !ins.zstd_packed && !ins.lz4?.packed;
}

export const ps4UpdateStep = defineStep<UpdateState>({
  id: "ps4update",
  title: () => msg().build.ps4UpdateTitle,
  initial: none,
  available: (c) => !!c.source && !isNetwork(c.source) && !c.whole && !!c.ins && takesUpdate(c.ins),
  context: (_c, s) => ({ merging: !!s.update }),
  onSource: () => none,
  // The job had no update: none is added to it.
  fromRequest: () => ({ ...none, offered: true }),
  Body,
  request: (c, s, req) => (s.update && !c.updateLater ? { ...req, source: s.update, patch_base: c.source } : req),
  summary: (c, s) => {
    if (!s.update || !s.info) return [];
    const t = msg().build;
    return [{ text: (c.updateLater ? t.ps4UpdateLater : t.ps4UpdateSummary)(s.info.version ?? "") }];
  },
  async laterJobs(c, s, req, taken) {
    if (!s.update || !c.updateLater) return [];
    const named = await api.generatedOutput(s.update, "pkg", c.out.dir, taken, null, null, withVersion(getNaming()));
    return [
      {
        source: s.update,
        format: "pkg",
        output: c.folder ? joinPath(joinPath(c.folder, "Updates"), basename(named)) : named,
        ...(c.folder && { make_folder: true }),
        update_for: req.output,
        compression_threads: null,
        inner: null,
        remove_backport: false,
        full_verify: req.full_verify,
        ...(req.verify_sums && { verify_sums: true }),
        // Once its own package is built.
        ...(req.delete_source && { delete_source: true }),
        lz4: null,
        kraken_level: req.kraken_level,
      },
    ];
  },
  findings(c, s) {
    const m = msg();
    if (!s.update) return [];
    if (isNetwork(s.update)) return [m.wbPatch.onDevice];
    if (s.error) return [s.error];
    if (!s.info) return [m.wbCheck.running];
    if (c.ins!.ps4_kind && s.info.ps4_kind !== "patch") return [m.build.ps4UpdateNotUpdate];
    if (s.info.title_id !== c.ins!.title_id) return [m.wbPatch.otherGame(s.info.title_id ?? "", c.ins!.title_id ?? "")];
    return [];
  },
});
