"use client";

import { useCallback, useEffect, useState } from "react";

import { ApiError } from "./api";

export type AsyncState<T> =
  | { status: "loading"; data: null; error: null }
  | { status: "success"; data: T; error: null }
  | { status: "error"; data: null; error: ApiError };

const LOADING = { status: "loading", data: null, error: null } as const;

function toApiError(cause: unknown, fallback: string): ApiError {
  if (cause instanceof ApiError) return cause;
  return new ApiError(
    0,
    "unknown_error",
    fallback,
    cause instanceof Error ? cause.message : String(cause),
  );
}


export function useAsyncData<T>(
  load: () => Promise<T>,
  errorMessage: string,
): { state: AsyncState<T>; reload: () => void } {
  const [nonce, setNonce] = useState(0);
  const [settled, setSettled] = useState<{
    load: () => Promise<T>;
    nonce: number;
    state: AsyncState<T>;
  } | null>(null);

  useEffect(() => {
    let cancelled = false;
    load()
      .then((data) => {
        if (cancelled) return;
        setSettled({ load, nonce, state: { status: "success", data, error: null } });
      })
      .catch((cause: unknown) => {
        if (cancelled) return;
        setSettled({
          load,
          nonce,
          state: { status: "error", data: null, error: toApiError(cause, errorMessage) },
        });
      });
    return () => {
      cancelled = true;
    };
  }, [load, nonce, errorMessage]);

  const reload = useCallback(() => setNonce((value) => value + 1), []);
  const isCurrent = settled !== null && settled.load === load && settled.nonce === nonce;
  return { state: isCurrent ? settled.state : LOADING, reload };
}
