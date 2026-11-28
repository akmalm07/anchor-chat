---
name: Anchor Chat
description: A warm, flat interface for private messaging by handle.
colors:
  primary: "#a6382b"
  primary-hover: "#8d2d22"
  primary-soft: "#f6e5dd"
  on-primary: "#fffaf5"
  welcome-paper: "#f0d9ce"
  welcome-ink: "#492c26"
  avatar-fill: "#eccec2"
  avatar-ink: "#75392d"
  connected: "#34724e"
  connecting: "#99680e"
  error-ink: "#8b251c"
  error-surface: "#fae9e3"
  page: "#f8f8f4"
  surface: "#fffefa"
  rail: "#f5f5ef"
  ink: "#25231f"
  muted: "#625f57"
  divider: "#dedcd4"
  field-border: "#c6c2b8"
typography:
  display:
    fontFamily: 'Manrope Variable, "Segoe UI", sans-serif'
    fontSize: "2.6875rem"
    fontWeight: 780
    lineHeight: 1.09
    letterSpacing: "-0.037em"
  headline:
    fontFamily: 'Manrope Variable, "Segoe UI", sans-serif'
    fontSize: "2rem"
    fontWeight: 780
    lineHeight: 1.15
    letterSpacing: "-0.035em"
  title:
    fontFamily: 'Manrope Variable, "Segoe UI", sans-serif'
    fontSize: "1.5rem"
    fontWeight: 780
    lineHeight: 1.1
    letterSpacing: "-0.035em"
  conversation-title:
    fontFamily: 'Manrope Variable, "Segoe UI", sans-serif'
    fontSize: "1.125rem"
    fontWeight: 780
    lineHeight: 1.35
  body:
    fontFamily: 'Manrope Variable, "Segoe UI", sans-serif'
    fontSize: "0.9375rem"
    fontWeight: 500
    lineHeight: 1.55
  control:
    fontFamily: 'Manrope Variable, "Segoe UI", sans-serif'
    fontSize: "0.875rem"
    fontWeight: 780
    lineHeight: 1.55
  label:
    fontFamily: 'Manrope Variable, "Segoe UI", sans-serif'
    fontSize: "0.8125rem"
    fontWeight: 780
    lineHeight: 1.55
  metadata:
    fontFamily: 'Manrope Variable, "Segoe UI", sans-serif'
    fontSize: "0.75rem"
    fontWeight: 500
    lineHeight: 1.55
  timestamp:
    fontFamily: 'Manrope Variable, "Segoe UI", sans-serif'
    fontSize: "0.6875rem"
    fontWeight: 500
    lineHeight: 1.55
rounded:
  message-corner: "4px"
  small: "8px"
  control: "10px"
  message: "13px"
  frame: "16px"
spacing:
  control-pad-block: "0.5rem"
  control-gap: "0.55rem"
  narrow-gutter: "1rem"
  rail-inset: "1.2rem"
  panel-inset: "1.5rem"
  wide-gutter: "2rem"
components:
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.on-primary}"
    typography: "{typography.control}"
    rounded: "{rounded.control}"
    padding: "0.5rem 0.9rem"
    height: "2.625rem"
  button-primary-hover:
    backgroundColor: "{colors.primary-hover}"
  button-secondary:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    typography: "{typography.control}"
    rounded: "{rounded.control}"
    padding: "0.5rem 0.9rem"
    height: "2.625rem"
  button-secondary-hover:
    backgroundColor: "{colors.primary-soft}"
  button-ghost-icon:
    backgroundColor: "transparent"
    textColor: "{colors.ink}"
    rounded: "{rounded.control}"
    width: "2.625rem"
    height: "2.625rem"
  button-ghost-icon-hover:
    backgroundColor: "{colors.primary-soft}"
  button-account-link:
    backgroundColor: "transparent"
    textColor: "{colors.primary}"
    typography: "{typography.label}"
    height: "2.375rem"
  button-account-link-hover:
    textColor: "{colors.primary-hover}"
  input-handle:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    typography: "{typography.body}"
    rounded: "{rounded.control}"
    padding: "0 0.85rem"
  input-message:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    typography: "{typography.body}"
    rounded: "{rounded.control}"
    padding: "0.65rem 0.8rem"
  thread-row:
    backgroundColor: "transparent"
    textColor: "{colors.ink}"
    padding: "0.8rem 1.2rem"
  thread-row-current:
    backgroundColor: "{colors.primary-soft}"
  welcome-card:
    backgroundColor: "{colors.surface}"
    rounded: "{rounded.frame}"
  message-incoming:
    backgroundColor: "{colors.rail}"
    textColor: "{colors.ink}"
    typography: "{typography.body}"
    rounded: "13px 13px 13px 4px"
    padding: "0.6rem 0.85rem 0.5rem"
  message-outgoing:
    backgroundColor: "{colors.primary-soft}"
    textColor: "{colors.ink}"
    typography: "{typography.body}"
    rounded: "13px 13px 4px 13px"
    padding: "0.6rem 0.85rem 0.5rem"
  notice-error:
    backgroundColor: "{colors.error-surface}"
    textColor: "{colors.error-ink}"
    rounded: "{rounded.small}"
    padding: "0.65rem 0.85rem"
---

# Design System — Anchor Chat

## Overview

**Creative North Star: "Warm paper and a red anchor"**

Anchor Chat pairs warm, matte surfaces with a single burnt-red action color. The anchor mark brings the warmth of the welcome screen into the workspace. Inside a conversation, the transcript and the current action carry the emphasis.

A single sans-serif gives page titles, handles, and messages a consistent voice. Fine dividers, gentle corners, and restrained line icons support the flow from passkey entry to conversation and device management.

**Key Characteristics**

- Burnt-red actions on pale mineral surfaces
- A warm welcome panel with a circular anchor and fine concentric rings
- Flat workspace panes separated by thin dividers
- Conversation direction signaled by placement, fill, and a small corner change
- Connection states presented with a colored dot and visible text

## Colors

### Primary

- **Burnt red** fills primary actions and the brand mark. Its deeper hover tone reinforces the action, and warm white keeps the primary button label legible.
- **Soft red** fills outgoing messages, selected threads, symbol tiles, and secondary or ghost hover states.
- **Welcome paper and welcome ink** give the introduction its warm field and dark heading. Related pink and brown tones distinguish circular avatars.

### Neutral

- **Mineral page, warm surface, and pale rail** define the page canvas, working panes, and conversation list. Incoming messages reuse the rail color.
- **Charcoal and warm gray** separate readable content from supporting text, placeholders, and metadata.
- **Divider and field border** define pane boundaries and interactive fields. The stronger border makes controls easier to locate.

### Status

- **Green, ochre, and burnt red** signal connected, connecting, and disconnected or inactive states. The label names the state alongside the dot.
- **Deep red on pale error paper** describes a problem where it occurs in the form, rail, conversation, or device panel.

**The Visible Status Rule.** Pair a connection dot with the state’s visible label.

## Typography

Manrope Variable serves throughout the interface, with Segoe UI and a sans-serif fallback. Heavy, tightly tracked page titles create hierarchy while body and message text share the same comfortable line height.

- **Display** (780, 2.6875rem, 1.09) sets the welcome heading on a wide viewport. It drops to 2.125rem at 50rem and 1.125rem at 40rem.
- **Headline and titles** set sign-in and linked devices at 2rem, the rail heading at 1.5rem, and the conversation handle at 1.125rem.
- **Body** (500, 0.9375rem, 1.55) carries messages and supporting copy. Welcome and account-form introductions cap at 34ch.
- **Controls and labels** use weight 780 at 0.875rem for standard buttons and 0.8125rem for form labels. Nearby status and preview text use the smaller scale in warm gray.
- **Metadata** steps to 0.75rem for encryption labels, dates, and device details, then to 0.6875rem with tabular numerals for message times.

**The Handle Hierarchy Rule.** Give the handle the strongest type in each conversation header or thread row, with the encryption label or preview directly beneath it.

## Layout

The public welcome frame centers within a 67rem maximum. Two nearly equal columns hold the illustration and account form. The signed-in workspace fills the viewport beneath the shared header and pairs a 16.5rem to 19.75rem rail with a flexible working pane. The thread list and transcript scroll within their panes. The account footer stays at the foot of the rail, and the composer stays below the transcript. The transcript and composer share a horizontal inset that scales between 1rem and 5.25rem.

- **50rem and below** tighten the welcome frame and reduce panel padding.
- **40rem and below** stack the welcome frame with the form first and a compact introduction underneath. The workspace switches to one pane, with a back control in the conversation or device view. When connection status is present, it takes the header slot for status text.
- **22rem and below** tighten the welcome margins and inner padding further.

## Elevation & Depth

Tonal separation and one-pixel boundaries keep the interface flat. The page canvas, welcome frame, rail, transcript, and list rows establish depth through their fills and shared edges. The transcript header and composer are separated from the message area by fine dividers.

**The Shared Edge Rule.** Use the divider color where peers meet, and reserve the stronger stroke for fields and outlined buttons.

## Shapes

Standard interactive controls and tinted symbol tiles use gently rounded corners (10px). The brand tile, notices, and device symbols use tighter corners (8px). The welcome frame clips its colored panels inside a softer perimeter (16px). Avatars, status dots, and the anchor medallion use circles.

Message bubbles use a small corner at the sender’s side (4px) and softer corners elsewhere (13px). The outgoing bubble uses its lower-right corner, and the incoming bubble uses its lower-left corner.

## Components

### Buttons

The solid primary marks committing actions such as account entry and sending. The account form stretches it across the field with the label and arrow at opposite ends. The surface-colored secondary uses a visible outline for new conversations and revocation. Rail utility icons use a square ghost button with an accessible name. Account mode switches use underlined text, and the linked-device back action uses red text with a left arrow.

Standard buttons have a 2.625rem minimum height. The compact revoke button uses 2.375rem, the account primary uses 2.9rem, and the send button is 2.85rem square. Hover shifts the button fill or border, active adds the accent border, and keyboard focus uses a 2px burnt-red outline with a 3px offset. Disabled standard buttons use 64% opacity. Button colors transition over 160ms with ease, and reduced motion removes transitions.

### Fields

The handle field combines a visible label, a subdued @ prefix, and a surface-colored input within one rounded border. Focus moves the border to burnt red and adds a soft-red outline to the enclosing field. The composer uses a labeled two-row textarea with a visible keyboard outline. It can grow to 8rem and aligns the send button to its lower edge. A pending send makes the draft read-only. An empty draft, an oversized draft, or an unavailable connection disables sending.

### Navigation

Conversation rows are full-width buttons. A circular two-letter avatar precedes a strong handle and a single-line preview. The hovered and current rows share the soft-red fill, and the current row exposes its state to assistive technology. Keyboard focus draws the outline inside the row. The account footer uses the same avatar and handle treatment with named controls for linked devices and sign-out.

### Containers

The welcome frame pairs the medallion and introductory copy with the warm-white action area. The two panels meet inside one border. The linked-device view uses a single divided list with a phone symbol, explicit device label, short identifier, and added date. A linked device has a compact outlined revoke button, and the current device is labeled “This device.”

### Transcript

Incoming messages sit left on pale rail paper, while outgoing messages sit right on soft red. Both use the same body text, a small corner on the sender’s side, and a small right-aligned timestamp. The compact layout preserves message direction and increases the bubble width limit from the desktop cap of 80% or 48ch to 87%. Dates appear centered above each date group. Long content wraps inside the bubble, and line breaks are preserved.

### Notices

An error appears in a compact rounded strip with deep-red text and a pale red fill. Place it beside the form or operation it describes. A device-inactive notice follows the current pane so it stays visible on narrow screens.

## Do's and Don'ts

- **Do** use the solid burnt-red button for committing actions and the outlined button for supporting actions.
- **Do** keep a visible label with a connection dot and give icon-only buttons an accessible name.
- **Do** keep message direction readable through alignment and corner shape as well as fill.
- **Do** keep the form first and expose a back action in the compact workspace.
- **Don't** add shadows to the welcome frame, conversation rail, or device rows.
- **Don't** use the soft-red message fill for incoming bubbles.
