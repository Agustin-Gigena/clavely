import type { ComponentChildren, Ref } from "preact";

interface PageHeaderProps {
  kicker: string;
  title: string;
  subtitle: ComponentChildren;
  titleRef?: Ref<HTMLHeadingElement>;
  titleTabIndex?: number;
  children?: ComponentChildren;
}

export function PageHeader({
  kicker,
  title,
  subtitle,
  titleRef,
  titleTabIndex,
  children,
}: PageHeaderProps) {
  return (
    <header class="page-header">
      <div>
        <div class="kicker">{kicker}</div>
        <h1 id="page-title" ref={titleRef} tabIndex={titleTabIndex}>
          {title}
        </h1>
        <p class="page-subtitle">{subtitle}</p>
      </div>
      <div class="top-actions">
        {children}
        <div class="avatar" aria-label="Signed in as owner">
          AG
        </div>
      </div>
    </header>
  );
}
