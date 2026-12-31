// The Build screen's step contract: each step owns its state, adds facts, patches the request.

import type { ComponentType, ReactNode } from "react";

import type { ConvertRequest, Format, Inspection, PackKind } from "../api";
import type { Job } from "../jobs";
import type { Output } from "../target";
import type { ToolId } from "../workbench/parts";
import type { Handoff } from "../workbench/store";

/** The packs row's chip: the pack format the output gets (none: plain files). */
export type PacksChoice = "none" | "zstd" | "lz4";
/** The packs rule: `keep` a plain request (the game's own packs byte for byte), `unpack` None on a packed game, else pack. */
export type PackMode = "keep" | "unpack" | "zstd" | "lz4";

/** Facts the steps derive from, in fold order: each step's `context` adds to it. */
export interface DeriveCtx {
  source: string | null;
  sourceIsImage: boolean;
  ins: Inspection | null;
  packs: PackMode;
  /** For `unpack`: whose packs are decoded. */
  unpackKind: "zstd" | "lz4" | null;
  /** Packs made by the job (named in a generated output), null for none. */
  packKind: PackKind | null;
  formats: Format[];
  defaultFormat: Format;
  /** A target listed but refused for this source (Convert's folder for a folder source). */
  formatDisabled: (f: Format) => string | undefined;
  /** `lz4`: LZ4's packed folder. */
  format: Format;
  removeBackport: boolean;
  /** The source is marked as an update but taken as the whole game (ps4Whole.tsx). */
  whole: boolean;
  /** The source is a PS4 update that becomes a package of its own (ps4Apart.tsx). */
  apart: boolean;
  /** An update is merged into the source: the request's source is the update. */
  merging: boolean;
  /** The update picked for the source becomes a package of its own, built after the game's (ps4Update.tsx); not `merging` then. */
  updateLater: boolean;
  /** What Workbench's Languages sent for this source. */
  handoff: Handoff | null;
}

export interface BuildCtx extends DeriveCtx {
  jobs: Job[];
  out: Output;
  /** The game's own folder, when its update or DLC are packaged with it: `Updates` and `DLC` go in there, as ps5-app-dumper lays them out. Else null. */
  folder: string | null;
  /** What the output is named from: a PS4 update when one is merged in (its version), else the source. */
  nameSource: string | null;
  openWorkbench: (tool: ToolId, path?: string) => void;
}

export interface SummaryLine {
  text: ReactNode;
  tone?: "warn" | "muted";
}

export interface StepProps<S> {
  ctx: BuildCtx;
  state: S;
  set: (patch: Partial<S>) => void;
}

export interface BuildStep<S> {
  id: string;
  /** Read at render time (the current language). */
  title: () => string;
  /** Another title for this source. */
  titleFor?(ctx: DeriveCtx): string | null;
  initial: S;
  /** Shown and folded at all (an unavailable step adds nothing to the request). */
  available(ctx: DeriveCtx): boolean;
  context?(ctx: DeriveCtx, state: S): Partial<DeriveCtx>;
  /** A new source, or the page emptied after a start (sticky choices kept). */
  onSource?(ctx: DeriveCtx, state: S): S;
  /** A reopened request's choices, applied once its source is read. */
  fromRequest?(req: ConvertRequest, state: S, ctx: DeriveCtx): S;
  Body: ComponentType<StepProps<S>>;
  request(ctx: BuildCtx, state: S, req: ConvertRequest): ConvertRequest;
  summary(ctx: BuildCtx, state: S): SummaryLine[];
  /** Why Build can't start, each a sentence. */
  findings?(ctx: BuildCtx, state: S): string[];
  /** More jobs queued before the game's (`req`, the finished request), which then runs last. */
  extraJobs?(ctx: BuildCtx, state: S, req: ConvertRequest): ConvertRequest[];
  /** Jobs queued after the game's (`req`), which need what it makes. `taken`: outputs already spoken for. */
  laterJobs?(ctx: BuildCtx, state: S, req: ConvertRequest, taken: string[]): Promise<ConvertRequest[]>;
}

export function defineStep<S>(s: BuildStep<S>): BuildStep<S> {
  return s;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type AnyStep = BuildStep<any>;
