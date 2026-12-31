// Build's DLC step: the DLC dumped as folders beside a game (or beside a DLC folder picked by itself), each an FPKG of its own, one job queued before the game's.

import { joinPath } from "../common";
import { msg, useMessages } from "../i18n";
import { setPrefs, usePrefs, getPrefs } from "../prefs";
import { Toggle } from "./fields";
import { defineStep, type DeriveCtx } from "./steps";

const packable = (c: DeriveCtx) => (c.ins?.dlc_beside ?? []).filter((d) => !d.problem);
const names = (c: DeriveCtx) => packable(c).map((d) => d.name ?? d.content_id.slice(20)).join(", ");
/** The DLC folders packaged with this build. */
export const builds = (c: DeriveCtx) => c.format === "pkg" && getPrefs().buildDlc && packable(c).length > 0;

export const dlcBesideStep = defineStep<object>({
  id: "dlcbeside",
  title: () => msg().build.dlcBesideTitle,
  titleFor: (c) => (c.ins?.additional_content ? msg().build.dlcOthersTitle : null),
  initial: {},
  // An add-on package goes with an installed game.
  available: (c) => c.format === "pkg" && !c.apart && !c.ins?.patch && !!c.ins?.dlc_beside?.length,
  Body: function Body({ ctx }) {
    const t = useMessages().build;
    const { buildDlc, dlcFriendlyNames } = usePrefs();
    const none = packable(ctx).length === 0;
    return (
      <>
        <Toggle label={t.dlcBesideSwitch} checked={buildDlc && !none} disabled={none} onChange={(on) => setPrefs({ buildDlc: on })} />
        <p className="muted">{t.dlcBesideHint}</p>
        <ul className="build-summary">
          {ctx.ins!.dlc_beside!.map((d) => (
            <li key={d.content_id} className={d.problem ? "warn" : "muted"}>
              {d.name && `${d.name} · `}
              <code className="mono">{dlcFriendlyNames && !d.problem ? d.file_name : d.content_id}</code>
              {d.problem && `: ${d.problem}`}
            </li>
          ))}
        </ul>
      </>
    );
  },
  request: (_c, _s, req) => req,
  summary: (c) => (builds(c) ? [{ text: msg().build.dlcBesideSummary(names(c)) }] : []),
  extraJobs: (c, _s, req) =>
    builds(c)
      ? [
          {
            source: c.source!,
            format: "pkg",
            output: c.folder ? joinPath(c.folder, "DLC") : c.out.dir,
            ...(c.folder && { make_folder: true }),
            dlc: packable(c).map((d) => d.content_id),
            dlc_beside: true,
            ...(getPrefs().dlcFriendlyNames && { dlc_names: packable(c).map((d) => d.file_name) }),
            compression_threads: null,
            inner: null,
            remove_backport: false,
            full_verify: req.full_verify,
            ...(req.verify_sums && { verify_sums: true }),
            // Each folder goes once its own package is built.
            ...(req.delete_source && { delete_source: true }),
            lz4: null,
            kraken_level: req.kraken_level,
          },
        ]
      : [],
});
