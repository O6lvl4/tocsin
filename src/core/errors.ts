export class TocsinError extends Error {
  constructor(
    message: string,
    public readonly code: string,
    public readonly cause?: unknown
  ) {
    super(message);
    this.name = "TocsinError";
  }
}

export class SourceError extends TocsinError {
  constructor(
    public readonly sourceKind: string,
    message: string,
    cause?: unknown
  ) {
    super(message, "SOURCE_ERROR", cause);
    this.name = "SourceError";
  }
}

export class AnalysisError extends TocsinError {
  constructor(message: string, cause?: unknown) {
    super(message, "ANALYSIS_ERROR", cause);
    this.name = "AnalysisError";
  }
}

export class RateLimitError extends SourceError {
  constructor(
    sourceKind: string,
    public readonly retryAfterMs: number
  ) {
    super(sourceKind, `Rate limited. Retry after ${retryAfterMs}ms`);
    this.name = "RateLimitError";
  }
}
