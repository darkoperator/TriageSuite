; What the TriageSuite installer does beyond copying files. Tauri's NSIS
; template includes this file before it defines PRODUCTNAME and the like, so
; only the macros, which it inserts later, may use those.
;
; The command-line binaries are in $INSTDIR\bin, not beside OxideLens.exe:
; Windows takes OxideLens.exe and oxidelens.exe for the same name.

!include LogicLib.nsh
!include WinMessages.nsh

; How the Hayabusa and Takajo step ended is said in the details list only, and
; the list is hidden unless this says otherwise.
ShowInstDetails show

; The folder of an install that this one does not replace, or empty.
Var TriageOldFolder

; Programs started from now on see the new PATH.
!macro TRIAGE_ENVIRONMENT_CHANGED
  SendMessage ${HWND_BROADCAST} ${WM_SETTINGCHANGE} 0 "STR:Environment" /TIMEOUT=5000
!macroend

; productName names both the install folder and the shortcuts. The folder is
; TriageSuite; the shortcuts are to say OxideLens. An OxideLens shortcut to
; anything but this install is someone else's: it stays, and so does ours,
; under the name it has.
!macro TRIAGE_RENAME_SHORTCUT FOLDER
  !insertmacro IsShortcutTarget "${FOLDER}\TriageSuite.lnk" "$INSTDIR\OxideLens.exe"
  Pop $0
  ${If} $0 = 1
    StrCpy $1 1
    ${If} ${FileExists} "${FOLDER}\OxideLens.lnk"
      !insertmacro IsShortcutTarget "${FOLDER}\OxideLens.lnk" "$INSTDIR\OxideLens.exe"
      Pop $1
    ${EndIf}
    ${If} $1 = 1
      Delete "${FOLDER}\OxideLens.lnk"
      Rename "${FOLDER}\TriageSuite.lnk" "${FOLDER}\OxideLens.lnk"
    ${Else}
      DetailPrint "${FOLDER}\OxideLens.lnk starts another program. The new shortcut is TriageSuite.lnk."
    ${EndIf}
  ${EndIf}
!macroend

; An OxideLens shortcut to the install in $TriageOldFolder starts this one.
!macro TRIAGE_RETARGET_SHORTCUT FOLDER
  !insertmacro IsShortcutTarget "${FOLDER}\OxideLens.lnk" "$TriageOldFolder\OxideLens.exe"
  Pop $0
  ${If} $0 = 1
    !insertmacro SetShortcutTarget "${FOLDER}\OxideLens.lnk" "$INSTDIR\OxideLens.exe"
  ${EndIf}
!macroend

!macro TRIAGE_DELETE_SHORTCUT FOLDER
  !insertmacro IsShortcutTarget "${FOLDER}\OxideLens.lnk" "$INSTDIR\OxideLens.exe"
  Pop $0
  ${If} $0 = 1
    !insertmacro UnpinShortcut "${FOLDER}\OxideLens.lnk"
    Delete "${FOLDER}\OxideLens.lnk"
  ${EndIf}
!macroend

; Tauri's template writes $INSTDIR to this key later. It also leaves the key
; when it uninstalls, so the folder may be gone.
!macro NSIS_HOOK_PREINSTALL
  ReadRegStr $TriageOldFolder SHCTX "${MANUPRODUCTKEY}" ""
  ${If} $TriageOldFolder == $INSTDIR
    StrCpy $TriageOldFolder ""
  ${EndIf}
!macroend

; The install in another folder stays on disk, but nothing starts it any more.
!macro TRIAGE_RETIRE_OLD_FOLDER
  nsExec::ExecToLog '"$INSTDIR\bin\TriageSuite.exe" setup path remove "$TriageOldFolder\bin"'
  Pop $0
  ${If} $0 != 0
    DetailPrint "$TriageOldFolder\bin was not removed from PATH ($0). Remove it by hand."
  ${EndIf}

  !insertmacro TRIAGE_RETARGET_SHORTCUT "$SMPROGRAMS"
  !insertmacro TRIAGE_RETARGET_SHORTCUT "$DESKTOP"

  ; The same folder can be written in two ways.
  GetFullPathName /SHORT $0 "$TriageOldFolder"
  GetFullPathName /SHORT $1 "$INSTDIR"
  ${If} $0 != $1
  ${AndIf} ${FileExists} "$TriageOldFolder\OxideLens.exe"
    DetailPrint "The earlier install in $TriageOldFolder was left there, and is no longer on PATH. Delete its files by hand."
    ; Both installs have the same entry in Installed apps, and it deletes that.
    DetailPrint "Do not run its uninstall.exe: this install would no longer be listed in Installed apps."
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ${If} $TriageOldFolder != ""
    !insertmacro TRIAGE_RETIRE_OLD_FOLDER
  ${EndIf}

  !insertmacro TRIAGE_RENAME_SHORTCUT "$SMPROGRAMS"
  ; There by now in a silent or passive install only. See .onGUIEnd.
  !insertmacro TRIAGE_RENAME_SHORTCUT "$DESKTOP"

  nsExec::ExecToLog '"$INSTDIR\bin\TriageSuite.exe" setup path add "$INSTDIR\bin"'
  Pop $0
  ${If} $0 != 0
    DetailPrint "$INSTDIR\bin was not added to PATH ($0). Add it by hand."
  ${EndIf}
  !insertmacro TRIAGE_ENVIRONMENT_CHANGED

  ; Installs Hayabusa and Takajo, and says so itself when it cannot.
  nsExec::ExecToLog '"$INSTDIR\bin\TriageSuite.exe" setup post-install --install-dir "$INSTDIR\bin"'
  Pop $0
!macroend

; The finish page creates its desktop shortcut after NSIS_HOOK_POSTINSTALL.
Function .onGUIEnd
  !insertmacro TRIAGE_RENAME_SHORTCUT "$DESKTOP"
FunctionEnd

!macro NSIS_HOOK_PREUNINSTALL
  ; Tauri's template asks this too, but only after this hook: cancelling there
  ; would leave the app installed without its PATH entry and shortcuts.
  !insertmacro CheckIfAppIsRunning "$INSTDIR\${MAINBINARYNAME}.exe" "${PRODUCTNAME}"

  nsExec::ExecToLog '"$INSTDIR\bin\TriageSuite.exe" setup path remove "$INSTDIR\bin"'
  Pop $0
  ${If} $0 != 0
    DetailPrint "$INSTDIR\bin was not removed from PATH ($0). Remove it by hand."
  ${EndIf}
  !insertmacro TRIAGE_ENVIRONMENT_CHANGED

  ; An update keeps the shortcuts, as the template does.
  ${If} $UpdateMode <> 1
    !insertmacro TRIAGE_DELETE_SHORTCUT "$SMPROGRAMS"
    !insertmacro TRIAGE_DELETE_SHORTCUT "$DESKTOP"
  ${EndIf}
!macroend
