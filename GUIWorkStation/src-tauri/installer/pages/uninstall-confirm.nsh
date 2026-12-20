; Functions used to add a `Delete app data` checkbox
; to the uninstaller confirmation page.
;
; The page itself is declared in `installer.nsi` with
; `!insertmacro MUI_UNPAGE_CONFIRM`.

!define /ifndef WS_EX_LAYOUTRTL 0x00400000

; Window handle of the `Delete app data` checkbox and whether it was checked,
; the state is read by `Section Uninstall`
Var DeleteAppDataCheckbox
Var DeleteAppDataCheckboxState

; Window handle of the inner dialog of the confirmation page and its DPI
Var ConfirmPageDialog
Var ConfirmPageDpi

; Extended style and DPI scaled bounds of the checkbox
Var CheckboxExStyle
Var CheckboxX
Var CheckboxY
Var CheckboxWidth
Var CheckboxHeight

Function un.ConfirmShow ; Add a `Delete app data` check box
  !insertmacro FUI_HIDE_LINES
  FindWindow $ConfirmPageDialog "#32770" "" $HWNDPARENT ; Find inner dialog
  System::Call "user32::GetDpiForWindow(p $ConfirmPageDialog) i .s"
  Pop $ConfirmPageDpi

  ${If} $(^RTL) = 1
    StrCpy $CheckboxExStyle "${__NSD_CheckBox_EXSTYLE} | ${WS_EX_LAYOUTRTL}"
    ${ScaleToDpi} 50 $ConfirmPageDpi $CheckboxX
  ${Else}
    StrCpy $CheckboxExStyle "${__NSD_CheckBox_EXSTYLE}"
    StrCpy $CheckboxX 0
  ${EndIf}
  ${ScaleToDpi} 100 $ConfirmPageDpi $CheckboxY
  ${ScaleToDpi} 400 $ConfirmPageDpi $CheckboxWidth
  ${ScaleToDpi} 25 $ConfirmPageDpi $CheckboxHeight

  System::Call 'user32::CreateWindowExW(i $CheckboxExStyle, w "${__NSD_CheckBox_CLASS}", w "$(deleteAppData)", i ${__NSD_CheckBox_STYLE}, i $CheckboxX, i $CheckboxY, i $CheckboxWidth, i $CheckboxHeight, p $ConfirmPageDialog, p0, p0, p0) p .s'
  Pop $DeleteAppDataCheckbox

  ; Forensic Workstation dark styling
  SetCtlColors $ConfirmPageDialog "" "${FUI_INK850}"
  Push $0
  GetDlgItem $0 $ConfirmPageDialog 1006
  ${If} $0 != 0
    !insertmacro FUI_LABEL $0 "Manrope" "9" "400" "${FUI_MIST200}"
  ${EndIf}
  GetDlgItem $0 $ConfirmPageDialog 1029
  ${If} $0 != 0
    !insertmacro FUI_LABEL $0 "Manrope Medium" "7" "500" "${FUI_MIST400}"
  ${EndIf}
  GetDlgItem $0 $ConfirmPageDialog 1000
  ${If} $0 != 0
    SetCtlColors $0 "${FUI_MIST300}" "${FUI_INK900}"
    !insertmacro FUI_FONT $0 "JetBrains Mono Medium" "8" "500"
    forensic_ui::SkinEdit $0 "${FUI_INK850}"
  ${EndIf}
  Pop $0

  !insertmacro FUI_FONT $DeleteAppDataCheckbox "Manrope Medium" "9" "500"
  SetCtlColors $DeleteAppDataCheckbox "${FUI_MIST100}" "${FUI_INK850}"
  forensic_ui::SkinToggle $DeleteAppDataCheckbox "checkbox" "${FUI_INK850}"

  ${If} $DeleteAppDataCheckboxState = 1 ; Pre-checked by `/DELETEAPPDATA`
    SendMessage $DeleteAppDataCheckbox ${BM_SETCHECK} ${BST_CHECKED} 0
  ${EndIf}
FunctionEnd

Function un.ConfirmLeave
  SendMessage $DeleteAppDataCheckbox ${BM_GETCHECK} 0 0 $DeleteAppDataCheckboxState
FunctionEnd
