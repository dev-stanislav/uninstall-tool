# uninstall-tool · Desktop design system

## Visual theme

Keep two reversible appearances over the same Windows application. Classic follows the native desktop theme, with standard menus, tabs and a compact table. Dark uses the supplied settings-window reference. A charcoal sidebar sits inside a near-black window. Familiar red, yellow and green window controls at top left sit above the uninstall-tool identity. Rows in the right pane share a single surface per section.

## Palette

| Color | Role |
|---|---|
| Window ink #111111 | Window surround and breathing room |
| Graphite #252525 | Inset navigation |
| Raised charcoal #1A1A1A | Table and preference groups |
| Slate #393939 | Current page or active row |
| Rule #303030 | Thin dividers inset from the edges |
| Chalk #F2F2F2 | Names, values, headings |
| Mist #ADADAD | Explanations and metadata |
| Sky #53A7F8 | Enabled switches, focus and selection indicators |

## Typography

Use embedded Inter 4.1 in both themes. Keep system menus, native window captions and Windows high contrast under OS control. Use 18 px SemiBold for the page title, 16 px SemiBold for section headings and 16 px Medium for settings rows. Compact rows and navigation use 15 px. Settings descriptions use 14 px Regular with #C1C1C4 text. Lists use 14 px Medium with 12 px Regular for publisher details. Use the same GDI font handle for measurement and rendering. Position every label on the physical pixel grid at the current monitor scale. Use fixed grayscale antialiasing with no font selector. Keep the sidebar name on one line, fitting it to the available width. Limit each row to one primary label and one secondary detail. App titles stay left-aligned. Date and size columns use a right-aligned edge.

## Components

Group related preferences inside 12 px corners. Make the whole row clickable, with a right-aligned value and chevron for a choice or a compact blue switch with a white thumb for a boolean. Use 27 px rounded tiles with white 19 px SVG symbols for navigation. Assign blue to applications, orange to startup, teal to monitoring, violet to backups, amber to history and steel to settings. The selected row keeps a graphite background. Use quiet silver 20 px outlines inside settings rows. Keep a 24-unit grid, round joins and round caps for the entire SVG set. The executable holds the original vectors, and the renderer caches each size and color for the current DPI. Reserve the colored circles for window commands. Preserve the native executable icon for product identity. Use no fictional user account or remote assets.

## Layout and interaction

Design the dark desktop at 918 × 638 logical pixels. Inset the left rail by 10 px, keep it near 27 percent of the window width and align the right pane beside it. The history control is a divided rounded pair of arrows. Group settings under appearance, monitoring, recovery and local data. The same frame surrounds program lists, startup, installation history, backup selection and review. Reduce metadata columns before truncating program names. Show additional fields through row details.

Provide hover, pressed, disabled and keyboard focus states. Keep labels stable while scanning. Text conveys protected objects and partial recordings independently of color. Keep destructive operations behind their existing review and confirmation steps. Respect Windows high contrast by using the native layout. Save appearance locally.

## Stitch screen brief

Build a Windows desktop application manager. Use an inset graphite sidebar and a quiet dark content pane. Put the identity, six navigation destinations and help on the left. On the right, place navigation, context actions and one focused workspace. For settings, show grouped rows for appearance, language, install capture and recovery with values and toggles on the right. For inventory, replace settings groups with the searchable, keyboard-operable application list. Keep the compact native layout available from the same settings view.
