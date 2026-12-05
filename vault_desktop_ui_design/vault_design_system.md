---
name: "Vault — Calm Utility Design System"
description: "A calm, high-contrast, offline-first desktop utility design system for Vault, built on a system UI font stack, 8px spacing grid, subtle borders, and a deep teal accent."
---

## Overview

Vault is a single-user, offline-first encrypted password, 2FA, and secure notes manager running in a native desktop window (1100×700, minimum 900×600) across Windows and Ubuntu. Its visual language is **calm, trustworthy, fast, and uncluttered**—like a well-crafted precision utility rather than a flashy consumer app.

The interface prioritizes scannability, generous breathing room, strong WCAG AA contrast, and obvious primary actions. Depth is conveyed through subtle tonal surface shifts and crisp 1px hairline borders rather than heavy drop shadows. Every interactive element has a visible keyboard focus ring and is reachable via keyboard navigation.

### Do's and Don'ts

- **Do** use only the native system UI font stack (`system-ui, Segoe UI, Ubuntu, sans-serif`) for UI copy and a system monospace stack (`ui-monospace, SFMono-Regular, Menlo, Consolas, Ubuntu Mono, monospace`) for passwords, 2FA codes, recovery codes, and keys.
- **Do** render all icons as simple, uniform 1.5px-stroke inline `<svg>` line icons.
- **Do** mask secrets by default, show clear but calm warnings, and surface timed security states (15s auto-remask, 30s clipboard clear).
- **Don't** load any external web fonts, icon fonts (no Material Symbols), photos, illustrations, or external images.
- **Don't** use OS-specific window chrome (no macOS traffic lights or Windows titlebar buttons).
- **Don't** use heavy shadows, gradients, glassmorphism, or decorative animations.
- **Don't** ever display passwords in the middle entry list.

## Colors

The palette pairs a calm deep teal primary (`#004352` / `#0F5C6E` in light mode, `#90D0E5` in dark mode) with cool neutral greys for surfaces and borders. Semantic status colors—red for destructive actions, amber for security warnings, and green for confirmations—are reserved strictly for state communication.

```yaml
colors:
  success: "#157347"
  on-success: "#FFFFFF"
  success-container: "#DCFCE7"
  on-success-container: "#0F5132"
  warning: "#9A5B00"
  on-warning: "#FFFFFF"
  warning-container: "#FEF3C7"
  on-warning-container: "#78350F"
  light:
    primary: "#004352"
    on-primary: "#FFFFFF"
    primary-container: "#0F5C6E"
    on-primary-container: "#FFFFFF"
    primary-tint: "#E6F2F5"
    on-primary-tint: "#004352"
    secondary: "#4B626A"
    on-secondary: "#FFFFFF"
    secondary-container: "#CEE7F0"
    on-secondary-container: "#1D343B"
    error: "#BA1A1A"
    on-error: "#FFFFFF"
    error-container: "#FFDAD6"
    on-error-container: "#93000A"
    background: "#F8F9FB"
    on-background: "#191C1D"
    surface: "#F8F9FB"
    surface-dim: "#D8DADC"
    surface-bright: "#FFFFFF"
    surface-container-lowest: "#FFFFFF"
    surface-container-low: "#F2F4F5"
    surface-container: "#ECEEEF"
    surface-container-high: "#E7E8EA"
    surface-container-highest: "#E1E3E4"
    on-surface: "#191C1D"
    surface-variant: "#DBE4E8"
    on-surface-variant: "#40484B"
    outline: "#70787C"
    outline-variant: "#D3D9DC"
    inverse-surface: "#2E3132"
    inverse-on-surface: "#EFF1F2"
  dark:
    primary: "#90D0E5"
    on-primary: "#003642"
    primary-container: "#0F5C6E"
    on-primary-container: "#DBF5FF"
    primary-tint: "#132E36"
    on-primary-tint: "#90D0E5"
    secondary: "#B2CAD3"
    on-secondary: "#1D343B"
    secondary-container: "#364C54"
    on-secondary-container: "#CEE7F0"
    error: "#FFB4AB"
    on-error: "#690005"
    error-container: "#93000A"
    on-error-container: "#FFDAD6"
    background: "#111415"
    on-background: "#E1E3E4"
    surface: "#111415"
    surface-dim: "#0B0F10"
    surface-bright: "#272A2C"
    surface-container-lowest: "#0B0F10"
    surface-container-low: "#191C1D"
    surface-container: "#1D2021"
    surface-container-high: "#272A2C"
    surface-container-highest: "#323536"
    on-surface: "#E1E3E4"
    surface-variant: "#40484B"
    on-surface-variant: "#BFC8CC"
    outline: "#899296"
    outline-variant: "#2F3638"
    inverse-surface: "#E1E3E4"
    inverse-on-surface: "#191C1D"
```

## Typography

Vault uses exclusively the native system UI font stack for all interface text and the native system monospace stack for secrets, 2FA codes, recovery keys, and technical metadata. No external web fonts are loaded.

Icons: Inline SVG (1.5px stroke, `stroke-linecap="round"`, `stroke-linejoin="round"`). Do not use Material Symbols or external icon fonts.

```yaml
typography:
  headline-md:
    fontFamily: "system-ui"
    fontSize: 22px
    fontWeight: 600
    lineHeight: 28px
    letterSpacing: -0.25px
  title-lg:
    fontFamily: "system-ui"
    fontSize: 16px
    fontWeight: 600
    lineHeight: 22px
    letterSpacing: -0.1px
  title-md:
    fontFamily: "system-ui"
    fontSize: 14px
    fontWeight: 600
    lineHeight: 20px
    letterSpacing: 0px
  body-md:
    fontFamily: "system-ui"
    fontSize: 14px
    fontWeight: 400
    lineHeight: 20px
    letterSpacing: 0px
  body-sm:
    fontFamily: "system-ui"
    fontSize: 13px
    fontWeight: 400
    lineHeight: 18px
    letterSpacing: 0px
  label-lg:
    fontFamily: "system-ui"
    fontSize: 13px
    fontWeight: 500
    lineHeight: 18px
    letterSpacing: 0px
  label-md:
    fontFamily: "system-ui"
    fontSize: 12px
    fontWeight: 500
    lineHeight: 16px
    letterSpacing: 0.1px
  label-sm:
    fontFamily: "system-ui"
    fontSize: 12px
    fontWeight: 500
    lineHeight: 16px
    letterSpacing: 0.2px
  mono-lg:
    fontFamily: "ui-monospace"
    fontSize: 18px
    fontWeight: 600
    lineHeight: 24px
    letterSpacing: 0.5px
  mono-md:
    fontFamily: "ui-monospace"
    fontSize: 14px
    fontWeight: 500
    lineHeight: 20px
    letterSpacing: 0px
  mono-sm:
    fontFamily: "ui-monospace"
    fontSize: 12px
    fontWeight: 400
    lineHeight: 16px
    letterSpacing: 0px
```

## Layout & Spacing

Vault uses a strict **8px spacing grid** (with a 4px half-step for tight icon-to-label alignment). The main unlocked application window (1100×700 target, 900×600 minimum) is divided into three persistent vertical columns separated by 1px hairline borders:

1. **Left Sidebar (220px fixed)**: Vault navigation (`All items`, `Favorites`, `Logins`, `Notes`, `Files`), `Tags` list, and bottom utility footer (`Settings`, `Lock Vault` with visible `Unlocked` status indicator).
2. **Middle Entry List (320px fixed)**: Sticky search input + `New` primary button, followed by a scrollable list of entries showing type icon, entry name, username/website-or-app subtitle, and favorite star.
3. **Right Detail Pane (flexible)**: Sticky header with entry title, category/tags summary, `Edit` and `Delete` actions, followed by a clean, spacious single-column field list where empty fields are hidden in view mode.

```yaml
spacing:
  gutter-xs: 4px
  gutter-sm: 8px
  gutter-md: 16px
  gutter-lg: 24px
  gutter-xl: 32px
  section: 40px
  page-margin: 24px
```

## Elevation & Depth

Vault relies on **low-contrast hairline borders** (`outline-variant`) and subtle tonal surface shifts (`surface-container-low` for the sidebar, `surface` for the entry list, `surface-container-lowest` for the detail pane and field cards) to separate regions cleanly. Heavy drop shadows are avoided; only transient floating feedback such as the clipboard-clear toast uses a minimal, subtle shadow.

## Shapes

Controls, cards, and inputs use a consistent **8px to 10px** corner radius for a calm, approachable utility feel. Pills (`full`) are reserved for small status badges and tags.

```yaml
rounded:
  sm: 4px
  DEFAULT: 8px
  md: 8px
  lg: 10px
  full: 9999px
```

## Motion & Micro-interaction

Motion is minimal, fast, and functional—never decorative. State transitions (hover, focus ring, button press) complete within 100ms. Transient feedback like the clipboard toast enters cleanly in 150ms and exits in 100ms. All animations honor `prefers-reduced-motion`.

```yaml
motion:
  state-change:
    duration: 100ms
    delay: 0ms
    timingFunction: ease-out
  surface-enter:
    duration: 150ms
    delay: 0ms
    timingFunction: cubic-bezier(0.2, 0, 0, 1)
  surface-exit:
    duration: 100ms
    delay: 0ms
    timingFunction: cubic-bezier(0.3, 0, 1, 1)
```

## Voice & Content Strategy

- **Tone of voice**: Calm, direct, and matter-of-fact. Avoids alarmist security jargon and marketing fluff.
- **Capitalisation**: Sentence case for all labels, headings, buttons, and menu items (e.g., `All items`, `Lock vault`, `Copy password`).
- **Terminology**: Use `Vault`, `Entry` / `Items`, `Logins`, `Notes`, `Files`, `Recovery codes`, `Lock vault`. Never say `Credentials`, `Records`, or `Assets`.
- **Action labels**: Verb-first where helpful (`New`, `Edit`, `Delete`, `Copy`, `Reveal`, `Open`, `Export`, `Lock vault`).
- **Security feedback**: Clear and non-scary—e.g., `Copied. Clipboard clears in 30 s.`, `Hides in 12 s`, `Unlocked`.

## Components

Component implementations live as individual HTML sticker sheet files in
`components/`. Each file contains the canonical, styled HTML components with
`<!-- COMPONENT: name -->` comment markers. Read each file before use.

- **Badge** → `@components/badge.html` — `badge-numeric`, `badge-dot`
- **Button** → `@components/button.html` — `button-primary`, `button-icon`, `button-with-icon`
- **Searchbar** → `@components/searchbar.html` — `searchbar-standard`, `searchbar-with-suggestions`
- **Toast** → `@components/toast.html` — `toast-success`
