; Forensic Workstation installer brand definitions.
;
; Shared palette, MUI text overrides and low-level helper macros. Included by
; installer.nsi after TAURIDIR is defined and before the MUI pages are created.

!ifndef FUI_BRAND_INCLUDED
!define FUI_BRAND_INCLUDED

!addplugindir "${TAURIDIR}\installer\plugins"

; Palette (matches GUIWorkStation/src/index.css)
!define FUI_INK950 "050910"
!define FUI_INK900 "070E18"
!define FUI_INK850 "0A1422"
!define FUI_INK800 "0D1A2B"
!define FUI_BRONZE300 "E2C283"
!define FUI_BRONZE200 "F0D9A8"
!define FUI_MIST100 "E7EEF8"
!define FUI_MIST200 "C9D7E9"
!define FUI_MIST300 "9FB2CB"
!define FUI_MIST400 "7489A5"
!define FUI_MIST500 "546780"
!define FUI_PULSE300 "7EE4F1"

; Modern UI theme
!define MUI_BGCOLOR "${FUI_INK850}"
!define MUI_TEXTCOLOR "${FUI_MIST100}"
!define MUI_INSTFILESPAGE_COLORS "${FUI_MIST100} ${FUI_INK850}"
!define MUI_INSTFILESPAGE_PROGRESSBAR "smooth colored"

; Welcome page copy
!define MUI_WELCOMEPAGE_TITLE "Forensic Workstation"
!define MUI_WELCOMEPAGE_TEXT "Version ${VERSION}  |  Windows x64$\r$\n$\r$\nThis wizard installs the AI-Assisted Digital Forensic Investigation and Intelligent Case Management System on this computer.$\r$\n$\r$\n- Evidence is acquired without modifying the host and hashed$\r$\n- Machine results require human review$\r$\n- Nothing is uploaded automatically$\r$\n$\r$\nClick Next to continue."

; Finish page copy (MUI_FINISHPAGE_RUN / SHOWREADME are defined by the template)
!define MUI_FINISHPAGE_TITLE "Installation Complete"
!define MUI_FINISHPAGE_TEXT "Forensic Workstation ${VERSION} has been installed successfully.$\r$\n$\r$\nClick Finish to close Setup."
!define MUI_FINISHPAGE_RUN_TEXT "Launch Forensic Workstation"

; Hook Modern UI's outer dialog and uninstaller dialog into the branding code.
!define MUI_CUSTOMFUNCTION_GUIINIT ForensicGuiInit
!define MUI_CUSTOMFUNCTION_UNGUIINIT un.ForensicUnGuiInit

; Extract the private installer fonts into $PLUGINSDIR and register them.
!macro FUI_EXTRACT_FONTS
  InitPluginsDir
  CreateDirectory "$PLUGINSDIR\fonts"
  File "/oname=$PLUGINSDIR\fonts\Cinzel-SemiBold.ttf" "${TAURIDIR}\installer\fonts\Cinzel-SemiBold.ttf"
  File "/oname=$PLUGINSDIR\fonts\Manrope-Regular.ttf" "${TAURIDIR}\installer\fonts\Manrope-Regular.ttf"
  File "/oname=$PLUGINSDIR\fonts\Manrope-Medium.ttf" "${TAURIDIR}\installer\fonts\Manrope-Medium.ttf"
  File "/oname=$PLUGINSDIR\fonts\Manrope-SemiBold.ttf" "${TAURIDIR}\installer\fonts\Manrope-SemiBold.ttf"
  File "/oname=$PLUGINSDIR\fonts\Manrope-Bold.ttf" "${TAURIDIR}\installer\fonts\Manrope-Bold.ttf"
  File "/oname=$PLUGINSDIR\fonts\JetBrainsMono-Regular.ttf" "${TAURIDIR}\installer\fonts\JetBrainsMono-Regular.ttf"
  File "/oname=$PLUGINSDIR\fonts\JetBrainsMono-Medium.ttf" "${TAURIDIR}\installer\fonts\JetBrainsMono-Medium.ttf"
!macroend

; Set the font of a control without leaking the GDI handle variable.
!macro FUI_FONT HWND FACE SIZE WEIGHT
  Push $9
  CreateFont $9 "${FACE}" "${SIZE}" "${WEIGHT}"
  SendMessage ${HWND} ${WM_SETFONT} $9 1
  Pop $9
!macroend

; Set colors and font of a static/edit control.
!macro FUI_LABEL HWND FACE SIZE WEIGHT COLOR
  Push $9
  SetCtlColors ${HWND} "${COLOR}" "${FUI_INK850}"
  CreateFont $9 "${FACE}" "${SIZE}" "${WEIGHT}"
  SendMessage ${HWND} ${WM_SETFONT} $9 1
  Pop $9
!macroend

; Style the outer installer/uninstaller dialog: footer, buttons and header.
!macro FUI_STYLE_OUTER
  Push $0
  Push $1

  SetCtlColors $HWNDPARENT "${FUI_MIST100}" "${FUI_INK950}"

  ; Next / Install / Finish / Close button (primary)
  GetDlgItem $0 $HWNDPARENT 1
  !insertmacro FUI_FONT $0 "Manrope SemiBold" "10" "600"
  forensic_ui::SkinButton $0 "primary" "${FUI_INK950}"

  ; Cancel / Close button (secondary)
  GetDlgItem $0 $HWNDPARENT 2
  !insertmacro FUI_FONT $0 "Manrope SemiBold" "10" "600"
  forensic_ui::SkinButton $0 "secondary" "${FUI_INK950}"

  ; Back button (secondary)
  GetDlgItem $0 $HWNDPARENT 3
  !insertmacro FUI_FONT $0 "Manrope SemiBold" "10" "600"
  forensic_ui::SkinButton $0 "secondary" "${FUI_INK950}"

  forensic_ui::DarkTitlebar $HWNDPARENT

  ; Header background
  GetDlgItem $0 $HWNDPARENT 1034
  SetCtlColors $0 "" "${FUI_INK850}"

  ; Header icon background
  GetDlgItem $0 $HWNDPARENT 1039
  SetCtlColors $0 "" "${FUI_INK850}"

  ; Header title
  GetDlgItem $0 $HWNDPARENT 1037
  SetCtlColors $0 "${FUI_BRONZE300}" "${FUI_INK850}"
  !insertmacro FUI_FONT $0 "Cinzel SemiBold" "11" "600"

  ; Header subtitle
  GetDlgItem $0 $HWNDPARENT 1038
  SetCtlColors $0 "${FUI_MIST300}" "${FUI_INK850}"
  !insertmacro FUI_FONT $0 "Manrope Medium" "9" "500"

  ; Footer branding (1028 is the visible BrandingText static, 1256 is MUI's text layer)
  GetDlgItem $0 $HWNDPARENT 1028
  !insertmacro FUI_FONT $0 "JetBrains Mono Medium" "8" "500"
  SendMessage $0 ${WM_SETTEXT} 0 "STR:FORENSIC WORKSTATION  ${VERSION}"
  forensic_ui::SkinBrand $0 "${FUI_INK950}" "${FUI_MIST400}"

  ; Remove the stock separator lines for a flat dark surface.
  !insertmacro FUI_HIDE_LINES

  Pop $1
  Pop $0
!macroend

; Modern UI re-shows one of its separator lines on every page transition;
; hide them again at the start of every page show callback.
!macro FUI_HIDE_LINES
  Push $0
  GetDlgItem $0 $HWNDPARENT 1035
  ShowWindow $0 0
  GetDlgItem $0 $HWNDPARENT 1036
  ShowWindow $0 0
  GetDlgItem $0 $HWNDPARENT 1045
  ShowWindow $0 0
  GetDlgItem $0 $HWNDPARENT 1256
  ShowWindow $0 0
  Pop $0
!macroend

!endif
