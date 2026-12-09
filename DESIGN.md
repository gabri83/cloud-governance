---
name: Cloud Governance Checker
description: An Apple-inspired workspace for source-level, multi-cloud governance.
colors:
  porcelain: "#f5f5f7"
  silver-rail: "#efeff3eb"
  white: "#fff"
  graphite: "#1d1d1f"
  button-text: "#303037"
  segment-label: "#55555f"
  muted: "#65656d"
  separator: "#dfdfe4"
  action-blue: "#006bd6"
  action-blue-hover: "#0058b0"
  focus-blue: "#0071e3"
  critical: "#b42335"
  warning: "#805500"
  success: "#187144"
  critical-wash: "#fff0f3"
  warning-wash: "#fff7e6"
  success-wash: "#eaf6ef"
typography:
  display:
    fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'
    fontSize: "32px"
    fontWeight: 650
    letterSpacing: "-.035em"
  body:
    fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'
    fontSize: "14px"
    lineHeight: 1.65
  label:
    fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'
    fontSize: "13px"
    fontWeight: 550
  mono:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
    fontSize: "12px"
rounded:
  badge: "6px"
  field: "8px"
  button: "9px"
  segment: "10px"
  panel: "16px"
spacing:
  sm: "8px"
  md: "16px"
  lg: "24px"
  panel: "28px"
components:
  button-primary:
    backgroundColor: "{colors.action-blue}"
    textColor: "{colors.white}"
    rounded: "{rounded.button}"
    padding: "9px 16px"
    height: "40px"
  button-secondary:
    backgroundColor: "{colors.white}"
    textColor: "{colors.button-text}"
    rounded: "{rounded.button}"
    padding: "9px 16px"
    height: "40px"
  text-input:
    backgroundColor: "{colors.white}"
    textColor: "{colors.graphite}"
    rounded: "{rounded.field}"
    padding: "8px 11px"
    height: "40px"
  source-segments:
    backgroundColor: "#ededf1"
    textColor: "{colors.segment-label}"
    rounded: "{rounded.segment}"
    padding: "3px"
  finding-status-badge:
    backgroundColor: "{colors.critical-wash}"
    textColor: "{colors.critical}"
    rounded: "{rounded.badge}"
    padding: "3px 7px"
  form-panel:
    backgroundColor: "{colors.white}"
    rounded: "{rounded.panel}"
    padding: "{spacing.panel}"
---

# Design System: Cloud Governance Checker

## Overview
**Creative North Star: "Evidence, Not Decoration"**

The interface is a quiet, native-feeling workspace for inspecting infrastructure source. Porcelain surfaces, a translucent silver rail, graphite system type, and restrained blue actions keep attention on code, findings, and proposed fixes. Familiar desktop conventions shape the experience without Apple marks or implied affiliation.

Scanning analyzes Terraform source without executing it; Terraformer imports are separate and use server-side credentials. Semantic color communicates finding severity and resolution; the rest of the interface stays neutral.

**Key Characteristics:** Porcelain canvas and translucent silver rail; compact system typography; blue actions; semantic finding states; source, locations, fixes, and recheck results kept together.
## Colors
Porcelain and silver neutrals form the working surfaces; blue marks action and focus, while semantic colors are reserved for finding states.

### Primary
- **Clear action blue**: Primary actions, selected source links, and selection cues.

### Neutral
- **Porcelain**, **translucent silver**, and **white**: Canvas, blurred app chrome, panels, and input surfaces.
- **Graphite** and **quiet gray**: Primary text and supporting metadata.
- **Fine separator**: Panel borders, table rules, and section divisions.

### Semantic
- **Critical red**, **caution amber**, and **resolved green**: Finding severity and verified resolution, never general decoration. Their pale washes distinguish status badges and review surfaces.
## Typography
**Display Font:** System UI (`-apple-system`, BlinkMacSystemFont, Segoe UI, sans-serif)  
**Body Font:** The same system UI stack  
**Label/Mono Font:** `ui-monospace`, SFMono-Regular, Menlo, Consolas, monospace

**Character:** Compact system type prioritizes scanning; monospace is reserved for Terraform and technical identifiers.

### Hierarchy
Display (650, 32px, tight tracking); headline (600, 20px); title (600, 15px); body (400, 14px, 1.65 line-height); labels (550, 13px); code (11-12px).
## Layout
The desktop shell pairs a fixed 240px rail with centered content capped at 1180px. The rail narrows to 216px and 190px; below 700px it becomes a compact header with segmented navigation. Fluid side padding, one-column inspection, and stacked form controls adapt to smaller screens; below 370px outer padding tightens. Panels use 28px desktop insets, reduced on narrow screens. The top bar stays sticky and translucent; content remains opaque.
## Elevation & Depth
Tonal changes, fine borders, and chrome blur do most of the work. Small, low-opacity shadows distinguish controls, selected segments, and panels; there is no heavy card elevation. State is reinforced with borders and semantic color, not shadow alone.
## Shapes
Controls are gently rounded (8-9px), segments use a 10px outer radius, panels 16px, and status badges 6px. Fine neutral strokes define edges. Code captions join cleanly to editors; selected states stay clipped within their panels.
## Components
### Buttons
Compact 9px rounded rectangles, at least 40px high. Primary is blue with white text; secondary is white with a fine gray border. Hover shifts the surface; focus uses a blue 3px offset outline; press adds a subtle inset shadow.
### Inputs / Fields
White surface, fine gray border, 8px radius, 40px minimum height. Focus uses a blue 3px offset outline; placeholders stay readable. Code areas are pale with monospaced text.
### Navigation
Desktop uses a translucent silver rail, subdued inactive links, and a graphite-tinted active row with blue icon cue. Mobile moves workspace choices into a horizontal segment beneath the product mark.

### Segments
Source modes use a light gray track; the selected white tab has a subtle shadow and semantic selected state.

### Finding Status Badge
Compact bordered chips use pale washes. Critical/high, medium, and resolved states retain red, amber, and green semantics independent of row selection.

### Form Panel
Opaque white surface, fine border, 16px corners, restrained ambient shadow, and generous desktop padding; related fields group by alignment and separators.
## Do's and Don'ts
### Do:
 - **Do** keep the canvas neutral and reserve blue for actions, focus, and selection.
 - **Do** preserve severity and resolved-state colors independently of row selection.
 - **Do** distinguish source scans (no Terraform execution) from credentialed Terraformer imports.
 - **Do** retain the responsive rail-to-segmented-navigation transition and visible keyboard focus.

### Don't:
 - **Don't** use Apple marks or imply Apple affiliation.
 - **Don't** imply scans change cloud infrastructure or imports run `terraform apply`.
 - **Don't** present unsupported resources as passed or imply custom security-policy upload; security checks use built-in rules.
 - **Don't** use finding colors as general decoration or add fake activity/window controls.
