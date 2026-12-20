; Forensic Workstation installer page callbacks.
;
; Included after the Modern UI pages are declared so that all $mui.* page
; variables exist at compile time.

; Shorter header subtitles keep every page to a single line inside the header
; band, since the full product name wraps and clips.
LangString MUI_TEXT_DIRECTORY_SUBTITLE ${LANG_ENGLISH} "Choose where Forensic Workstation will be installed."
LangString MUI_TEXT_INSTALLING_SUBTITLE ${LANG_ENGLISH} "Please wait while Setup installs Forensic Workstation."
LangString MUI_UNTEXT_CONFIRM_TITLE ${LANG_ENGLISH} "Uninstall Forensic Workstation"
LangString MUI_UNTEXT_CONFIRM_SUBTITLE ${LANG_ENGLISH} "Remove Forensic Workstation from this computer."
LangString MUI_UNTEXT_UNINSTALLING_TITLE ${LANG_ENGLISH} "Uninstalling Forensic Workstation"
LangString MUI_UNTEXT_UNINSTALLING_SUBTITLE ${LANG_ENGLISH} "Please wait while Setup removes Forensic Workstation."
LangString uninstallApp ${LANG_ENGLISH} "Uninstall Forensic Workstation"

Function ForensicGuiInit
  !insertmacro FUI_EXTRACT_FONTS
  forensic_ui::LoadFonts "$PLUGINSDIR\fonts"
  !insertmacro FUI_STYLE_OUTER
FunctionEnd

Function un.ForensicUnGuiInit
  !insertmacro FUI_EXTRACT_FONTS
  forensic_ui::LoadFonts "$PLUGINSDIR\fonts"
  !insertmacro FUI_STYLE_OUTER
FunctionEnd

Function ForensicWelcomeShow
  !insertmacro FUI_HIDE_LINES
  SetCtlColors $mui.WelcomePage "" "${FUI_INK850}"
  SetCtlColors $mui.WelcomePage.Title "${FUI_BRONZE300}" "${FUI_INK850}"
  !insertmacro FUI_FONT $mui.WelcomePage.Title "Cinzel SemiBold" "14" "600"
  SetCtlColors $mui.WelcomePage.Text "${FUI_MIST200}" "${FUI_INK850}"
  !insertmacro FUI_FONT $mui.WelcomePage.Text "Manrope" "10" "400"
FunctionEnd

Function ForensicDirectoryShow
  Push $0
  Push $1
  !insertmacro FUI_HIDE_LINES
  FindWindow $0 "#32770" "" $HWNDPARENT
  ${If} $0 != 0
    SetCtlColors $0 "" "${FUI_INK850}"
    GetDlgItem $1 $0 1006
    ${If} $1 != 0
      !insertmacro FUI_LABEL $1 "Manrope" "10" "400" "${FUI_MIST200}"
    ${EndIf}
    GetDlgItem $1 $0 1020
    ${If} $1 != 0
      SetCtlColors $1 "${FUI_MIST300}" "${FUI_INK850}"
      !insertmacro FUI_FONT $1 "Manrope SemiBold" "9" "600"
      forensic_ui::SkinGroup $1 "${FUI_INK850}"
    ${EndIf}
    GetDlgItem $1 $0 1019
    ${If} $1 != 0
      SetCtlColors $1 "${FUI_MIST100}" "${FUI_INK900}"
      !insertmacro FUI_FONT $1 "Manrope Medium" "10" "500"
      forensic_ui::SkinEdit $1 "${FUI_INK850}"
    ${EndIf}
    GetDlgItem $1 $0 1001
    ${If} $1 != 0
      !insertmacro FUI_FONT $1 "Manrope SemiBold" "9" "600"
      forensic_ui::SkinButton $1 "secondary" "${FUI_INK850}"
    ${EndIf}
    GetDlgItem $1 $0 1023
    ${If} $1 != 0
      !insertmacro FUI_LABEL $1 "JetBrains Mono Medium" "8" "500" "${FUI_MIST400}"
    ${EndIf}
    GetDlgItem $1 $0 1024
    ${If} $1 != 0
      !insertmacro FUI_LABEL $1 "JetBrains Mono Medium" "8" "500" "${FUI_MIST400}"
    ${EndIf}
  ${EndIf}
  Pop $1
  Pop $0
FunctionEnd

Function ForensicInstFilesShow
  Push $0
  Push $1
  !insertmacro FUI_HIDE_LINES
  FindWindow $0 "#32770" "" $HWNDPARENT
  ${If} $0 != 0
    SetCtlColors $0 "" "${FUI_INK850}"
    GetDlgItem $1 $0 1006
    ${If} $1 != 0
      !insertmacro FUI_LABEL $1 "Manrope SemiBold" "9" "600" "${FUI_MIST100}"
    ${EndIf}
    GetDlgItem $1 $0 1004
    ${If} $1 != 0
      forensic_ui::SkinProgress $1 "${FUI_INK850}"
    ${EndIf}
    GetDlgItem $1 $0 1027
    ${If} $1 != 0
      !insertmacro FUI_FONT $1 "Manrope SemiBold" "9" "600"
      forensic_ui::SkinButton $1 "secondary" "${FUI_INK850}"
    ${EndIf}
    GetDlgItem $1 $0 1016
    ${If} $1 != 0
      SetCtlColors $1 "${FUI_MIST300}" "${FUI_INK950}"
      forensic_ui::SkinLog $1 "${FUI_INK950}" "${FUI_MIST300}"
    ${EndIf}
  ${EndIf}
  Pop $1
  Pop $0
FunctionEnd

Function un.ForensicInstFilesShow
  Push $0
  Push $1
  !insertmacro FUI_HIDE_LINES
  FindWindow $0 "#32770" "" $HWNDPARENT
  ${If} $0 != 0
    SetCtlColors $0 "" "${FUI_INK850}"
    GetDlgItem $1 $0 1006
    ${If} $1 != 0
      !insertmacro FUI_LABEL $1 "Manrope SemiBold" "9" "600" "${FUI_MIST100}"
    ${EndIf}
    GetDlgItem $1 $0 1004
    ${If} $1 != 0
      forensic_ui::SkinProgress $1 "${FUI_INK850}"
    ${EndIf}
    GetDlgItem $1 $0 1027
    ${If} $1 != 0
      !insertmacro FUI_FONT $1 "Manrope SemiBold" "9" "600"
      forensic_ui::SkinButton $1 "secondary" "${FUI_INK850}"
    ${EndIf}
    GetDlgItem $1 $0 1016
    ${If} $1 != 0
      SetCtlColors $1 "${FUI_MIST300}" "${FUI_INK950}"
      forensic_ui::SkinLog $1 "${FUI_INK950}" "${FUI_MIST300}"
    ${EndIf}
  ${EndIf}
  Pop $1
  Pop $0
FunctionEnd

Function ForensicFinishShow
  !insertmacro FUI_HIDE_LINES
  SetCtlColors $mui.FinishPage "" "${FUI_INK850}"
  SetCtlColors $mui.FinishPage.Title "${FUI_BRONZE300}" "${FUI_INK850}"
  !insertmacro FUI_FONT $mui.FinishPage.Title "Cinzel SemiBold" "14" "600"
  SetCtlColors $mui.FinishPage.Text "${FUI_MIST200}" "${FUI_INK850}"
  !insertmacro FUI_FONT $mui.FinishPage.Text "Manrope" "9" "400"

  ${If} $mui.FinishPage.Run != 0
    SetCtlColors $mui.FinishPage.Run "${FUI_MIST100}" "${FUI_INK850}"
    !insertmacro FUI_FONT $mui.FinishPage.Run "Manrope Medium" "9" "500"
    forensic_ui::SkinToggle $mui.FinishPage.Run "checkbox" "${FUI_INK850}"
  ${EndIf}
  ${If} $mui.FinishPage.ShowReadme != 0
    SetCtlColors $mui.FinishPage.ShowReadme "${FUI_MIST100}" "${FUI_INK850}"
    !insertmacro FUI_FONT $mui.FinishPage.ShowReadme "Manrope Medium" "9" "500"
    forensic_ui::SkinToggle $mui.FinishPage.ShowReadme "checkbox" "${FUI_INK850}"
  ${EndIf}
FunctionEnd
