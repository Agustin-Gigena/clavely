export function Logo({ subtitle }: { subtitle?: string }) {
  return (
    <span class="logo" role="img" aria-label="clavely">
      <svg
        class="logo-mark"
        width="38"
        height="38"
        viewBox="0 0 128 128"
        aria-hidden="true"
        focusable="false"
      >
        <defs>
          <linearGradient
            id="logoMarkGrad"
            x1="14"
            y1="14"
            x2="114"
            y2="114"
            gradientUnits="userSpaceOnUse"
          >
            <stop stop-color="#67e8f9" />
            <stop offset=".52" stop-color="#818cf8" />
            <stop offset="1" stop-color="#f0abfc" />
          </linearGradient>
          <linearGradient
            id="logoMarkGradSoft"
            x1="14"
            y1="14"
            x2="114"
            y2="114"
            gradientUnits="userSpaceOnUse"
          >
            <stop stop-color="#67e8f9" stop-opacity=".35" />
            <stop offset=".52" stop-color="#818cf8" stop-opacity=".28" />
            <stop offset="1" stop-color="#f0abfc" stop-opacity=".35" />
          </linearGradient>
        </defs>
        <rect
          x="14"
          y="14"
          width="100"
          height="100"
          rx="29"
          fill="none"
          stroke="url(#logoMarkGradSoft)"
          stroke-width="1.5"
        />
        <circle
          cx="64"
          cy="64"
          r="34"
          fill="none"
          stroke="url(#logoMarkGrad)"
          stroke-width="3.4"
        />
        <circle
          cx="64"
          cy="64"
          r="25"
          fill="none"
          stroke="#dbeafe"
          stroke-opacity=".16"
          stroke-width="1.2"
        />
        <path
          d="M37.5 52.5A34 34 0 0 1 64 30"
          fill="none"
          stroke="#67e8f9"
          stroke-opacity=".7"
          stroke-width="1.8"
          stroke-linecap="round"
        />
        <path
          d="M90.5 75.5A34 34 0 0 1 64 98"
          fill="none"
          stroke="#f0abfc"
          stroke-opacity=".55"
          stroke-width="1.8"
          stroke-linecap="round"
        />
        <circle
          cx="64"
          cy="49"
          r="9"
          fill="none"
          stroke="url(#logoMarkGrad)"
          stroke-width="3"
        />
        <path
          d="M64 58V88M64 73H74M64 80H70"
          fill="none"
          stroke="url(#logoMarkGrad)"
          stroke-width="3.2"
          stroke-linecap="round"
        />
      </svg>
      <span class="logo-text">
        <span class="logo-wordmark">clavely</span>
        {subtitle && <span class="logo-sub">{subtitle}</span>}
      </span>
    </span>
  );
}
