; What's new page showing the changelog of the version being installed.
;
; Declared in installer.nsi right after the welcome page. The generated include
; is rendered from GUIWorkStation/src/lib/changelog.json by
; .github/scripts/build_changelog.py, so the installer shows the same top
; release changelog as the app and signed updater manifest.

!include "${TAURIDIR}\installer\changelog.generated.nsh"

Var ChangelogDialog
Var ChangelogMeta
Var ChangelogIntro
Var ChangelogEdit

Page custom PageChangelog

Function PageChangelog
  ${If} $PassiveMode = 1
    Abort
  ${EndIf}

  !insertmacro MUI_HEADER_TEXT "What's new" "Changes in version ${FUI_CHANGELOG_VERSION}"

  nsDialogs::Create 1018
  Pop $ChangelogDialog
  ${If} $ChangelogDialog == error
    Abort
  ${EndIf}
  SetCtlColors $ChangelogDialog "" "${FUI_INK850}"

  ${NSD_CreateLabel} 0u 0u 100% 12u "Forensic Workstation ${FUI_CHANGELOG_VERSION}  |  ${FUI_CHANGELOG_DATE}"
  Pop $ChangelogMeta
  !insertmacro FUI_LABEL $ChangelogMeta "JetBrains Mono Medium" "8" "500" "${FUI_BRONZE300}"

  ${NSD_CreateLabel} 0u 15u 100% 10u "Changes in this release:"
  Pop $ChangelogIntro
  !insertmacro FUI_LABEL $ChangelogIntro "Manrope SemiBold" "9" "600" "${FUI_MIST100}"

  ; Multiline read-only edit with vertical scrolling. Each bullet is appended as
  ; its own chunk by FUI_CHANGELOG_FILL so the full changelog never has to fit in
  ; one NSIS string variable (1024-character limit).
  !define /ifndef FUI_CHANGELOG_EDIT_STYLE ${DEFAULT_STYLES}|${WS_TABSTOP}|${WS_VSCROLL}|${ES_MULTILINE}|${ES_AUTOVSCROLL}|${ES_WANTRETURN}
  nsDialogs::CreateControl EDIT ${FUI_CHANGELOG_EDIT_STYLE} ${WS_EX_CLIENTEDGE} 0u 27u 100% -27u ""
  Pop $ChangelogEdit
  ${If} $ChangelogEdit == error
    Abort
  ${EndIf}

  SetCtlColors $ChangelogEdit "${FUI_MIST200}" "${FUI_INK900}"
  !insertmacro FUI_FONT $ChangelogEdit "Manrope" "9" "400"
  !insertmacro FUI_CHANGELOG_FILL $ChangelogEdit
  SendMessage $ChangelogEdit ${EM_SETREADONLY} 1 0
  forensic_ui::SkinEdit $ChangelogEdit "${FUI_INK900}"

  ${NSD_SetFocus} $ChangelogEdit
  nsDialogs::Show
FunctionEnd
