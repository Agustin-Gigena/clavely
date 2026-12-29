import { useEffect, useRef, useState } from "preact/hooks";

interface TokenModalProps {
  keyName: string;
  token: string;
  onClose: () => void;
}

export function TokenModal({ keyName, token, onClose }: TokenModalProps) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const copyRef = useRef<HTMLButtonElement>(null);
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState<string | null>(null);

  useEffect(() => {
    const previousFocus =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    copyRef.current?.focus();
    return () => {
      queueMicrotask(() => {
        if (
          previousFocus &&
          previousFocus !== document.body &&
          previousFocus !== document.documentElement &&
          previousFocus.isConnected
        ) {
          previousFocus.focus();
          return;
        }
        const fallback = document.querySelector<HTMLElement>("main h1");
        if (fallback) {
          if (!fallback.hasAttribute("tabindex")) fallback.tabIndex = -1;
          fallback.focus();
        }
      });
    };
  }, []);

  const handleKeyDown = (event: KeyboardEvent) => {
    if (event.key === "Escape") {
      event.preventDefault();
      onClose();
      return;
    }
    if (event.key !== "Tab") return;
    const container = dialogRef.current;
    if (!container) return;
    const focusable = Array.from(container.querySelectorAll<HTMLElement>("button:not([disabled])"));
    if (focusable.length === 0) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    const active = document.activeElement;
    if (event.shiftKey) {
      if (active === first || !container.contains(active)) {
        event.preventDefault();
        last.focus();
      }
    } else if (active === last || !container.contains(active)) {
      event.preventDefault();
      first.focus();
    }
  };

  const copyToken = async () => {
    setCopyError(null);
    try {
      await navigator.clipboard.writeText(token);
      setCopied(true);
    } catch {
      setCopyError("Could not copy the token. Select the token and copy it manually.");
    }
  };

  return (
    <div class="dialog-backdrop">
      <div
        ref={dialogRef}
        class="dialog dialog-wide"
        role="dialog"
        aria-modal="true"
        aria-labelledby="token-modal-title"
        onKeyDown={handleKeyDown}
      >
        <h2 id="token-modal-title" class="dialog-title">
          API key token
        </h2>
        <p class="write-only-notice">
          Copy this token now. It is shown only once and cannot be displayed again.
        </p>
        <p class="hint">
          Key: <span class="mono">{keyName}</span>
        </p>
        <code class="token-value">{token}</code>
        {copyError && (
          <p class="error-banner" role="alert">
            {copyError}
          </p>
        )}
        {copied && (
          <p class="notice" role="status">
            Token copied.
          </p>
        )}
        <div class="dialog-actions">
          <button ref={copyRef} type="button" class="btn" onClick={copyToken}>
            Copy
          </button>
          <button type="button" class="btn btn-primary" onClick={onClose}>
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
