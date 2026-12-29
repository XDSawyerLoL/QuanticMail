Unicode true
Name "Quantic Sillage - Alpha native"
OutFile "${OUTPUT_EXE}"
RequestExecutionLevel user
InstallDir "$LOCALAPPDATA\QuanticSillage\Alpha-${BUILD_ID}"
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUninstDetails show
Page instfiles
UninstPage instfiles
; One per-user entry in Windows "Apps & features" (HKCU, no administrator).
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\QuanticSillageHub"
!define BUILD_UNINSTALLER "Uninstall-Quantic-Sillage-Alpha.exe"

; Update path: once the new build is fully installed, retire older builds
; through their own explicit-inventory uninstallers. Private vaults live in
; %LOCALAPPDATA%\quantic-test-* (outside every Alpha-* build directory) and
; are never touched. An older build is kept, untouched, when its uninstaller
; refuses (for example while Sentinel is registered) or when its directory is
; a junction/reparse point.
Function RetireOlderBuilds
 ClearErrors
 FindFirst $R0 $R1 "$LOCALAPPDATA\QuanticSillage\Alpha-*"
 IfErrors retire_end
 retire_loop:
  StrCmp $R1 "" retire_close
  StrCmp $R1 "Alpha-${BUILD_ID}" retire_next
  StrCpy $R2 "$LOCALAPPDATA\QuanticSillage\$R1"
  System::Call 'kernel32::GetFileAttributesW(w R2)i.R3'
  IntCmp $R3 -1 retire_next
  IntOp $R4 $R3 & 0x400
  IntCmp $R4 0 0 retire_skip_reparse retire_skip_reparse
  IntOp $R4 $R3 & 0x10
  IntCmp $R4 0 retire_next
  IfFileExists "$R2\${BUILD_UNINSTALLER}" 0 retire_next
  ClearErrors
  ; _?= keeps the old uninstaller in place so ExecWait really waits for it.
  ExecWait '"$R2\${BUILD_UNINSTALLER}" /S _?=$R2' $R5
  IfErrors retire_keep
  StrCmp $R5 "0" 0 retire_keep
  Delete "$R2\${BUILD_UNINSTALLER}"
  ; Non-recursive: a folder that still holds unknown files stays.
  RMDir "$R2\app"
  RMDir "$R2"
  DetailPrint "Ancienne version retiree : $R1 (coffre conserve)"
  Goto retire_next
 retire_skip_reparse:
  DetailPrint "Ancienne version ignoree (lien de dossier refuse) : $R1"
  Goto retire_next
 retire_keep:
  DetailPrint "Ancienne version conservee : $R1 (desinstallateur, code $R5)"
 retire_next:
  ClearErrors
  FindNext $R0 $R1
  IfErrors retire_close
  Goto retire_loop
 retire_close:
 FindClose $R0
 retire_end:
FunctionEnd

Section "Quantic Sillage laboratory"
 SetShellVarContext current
 StrCpy $INSTDIR "$LOCALAPPDATA\QuanticSillage\Alpha-${BUILD_ID}"
 ; This installer cannot update an existing installation or touch any vault.
 IfFileExists "$INSTDIR\." 0 fresh
 SetErrorLevel 1
 Abort "A build directory already exists. No files were replaced."
 fresh:
 ; Do not overwrite unrelated user shortcuts either.
 IfFileExists "$SMPROGRAMS\Quantic Sillage\Alpha-${BUILD_ID}.lnk" 0 check_desktop
 SetErrorLevel 1
 Abort "A shortcut with this build name already exists."
 check_desktop:
 IfFileExists "$DESKTOP\Quantic Sillage Alpha-${BUILD_ID}.lnk" 0 install
 SetErrorLevel 1
 Abort "A desktop shortcut with this build name already exists."
 install:
 SetOverwrite off
 SetOutPath "$INSTDIR\app"
 File /r "${PACKAGE_DIR}\*"
 IfErrors failed
 ; Write the uninstaller inside this build's directory only.
 WriteUninstaller "$INSTDIR\Uninstall-Quantic-Sillage-Alpha.exe"
 IfErrors failed
 CreateDirectory "$SMPROGRAMS\Quantic Sillage"
 ; Windows Forms dashboard is local-only; Start Menu and Desktop shortcuts
 ; use checked SHA-256 pins with dedicated native bootstrap, not PowerShell.
 ClearErrors
 CreateShortCut "$SMPROGRAMS\Quantic Sillage\Alpha-${BUILD_ID}.lnk" "$INSTDIR\app\bin\Quantic-Sillage-Launcher.exe" "${MANIFEST_PIN} ${VAULT_PIN}" "$INSTDIR\app\bin\Vault-PQ-lab.exe" 0 SW_SHOWNORMAL
 IfErrors failed
 ClearErrors
 CreateShortCut "$DESKTOP\Quantic Sillage Alpha-${BUILD_ID}.lnk" "$INSTDIR\app\bin\Quantic-Sillage-Launcher.exe" "${MANIFEST_PIN} ${VAULT_PIN}" "$INSTDIR\app\bin\Vault-PQ-lab.exe" 0 SW_SHOWNORMAL
 IfErrors failed
 ClearErrors
 CreateShortCut "$SMPROGRAMS\Quantic Sillage\Uninstall Alpha-${BUILD_ID}.lnk" "$INSTDIR\Uninstall-Quantic-Sillage-Alpha.exe"
 IfErrors failed
 ; Registration and retirement of older builds happen only after this build
 ; is complete, so a failed update never leaves the user without a Hub.
 ClearErrors
 WriteRegStr HKCU "${UNINST_KEY}" "DisplayName" "Quantic Sillage"
 WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion" "${BUILD_ID}"
 WriteRegStr HKCU "${UNINST_KEY}" "Publisher" "Quantic Sillage"
 WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
 WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" '"$INSTDIR\${BUILD_UNINSTALLER}"'
 WriteRegStr HKCU "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\${BUILD_UNINSTALLER}" /S'
 WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
 WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1
 IfErrors 0 registered
 DetailPrint "Inscription dans Applications et fonctionnalites impossible."
 registered:
 Call RetireOlderBuilds
 SetErrorLevel 0
 Goto done
 failed:
 SetErrorLevel 1
 Abort "Installation incomplete. Original identity data was not modified."
 done:
SectionEnd

Section "Uninstall"
 SetShellVarContext current
 ; Never accept a caller-supplied install path or delete an adjacent Alpha.
 StrCpy $INSTDIR "$LOCALAPPDATA\QuanticSillage\Alpha-${BUILD_ID}"
 IfFileExists "$INSTDIR\Uninstall-Quantic-Sillage-Alpha.exe" found
 SetErrorLevel 2
 Abort "The expected build uninstaller does not exist. No files removed."
 found:
 ; A separately installed resident agent retains its own executable,
 ; locks and audit log. Never silently remove the UI while it is registered.
 ClearErrors
 ReadRegStr $2 HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "QuanticSentinelUserAgent"
 IfErrors noagent
 StrCmp $2 "" noagent
 MessageBox MB_OK|MB_ICONEXCLAMATION "Desactivez d'abord Sentinel dans Protection. Aucun fichier de cette version n'a ete supprime." /SD IDOK
 SetErrorLevel 3
 Quit
 noagent:
 ; Compiler-generated explicit inventory: checks all junctions first,
 ; then deletes known build files only, and removes only empty folders.
 !include "${UNINSTALL_NSH}"
 Delete "$SMPROGRAMS\Quantic Sillage\Alpha-${BUILD_ID}.lnk"
 Delete "$DESKTOP\Quantic Sillage Alpha-${BUILD_ID}.lnk"
 Delete "$SMPROGRAMS\Quantic Sillage\Uninstall Alpha-${BUILD_ID}.lnk"
 RMDir "$SMPROGRAMS\Quantic Sillage"
 Delete "$INSTDIR\Uninstall-Quantic-Sillage-Alpha.exe"
 RMDir "$INSTDIR"
 RMDir "$LOCALAPPDATA\QuanticSillage"
 ; Remove the Apps & features entry only when it describes this build
 ; (a newer build that retires this one keeps its own entry).
 ReadRegStr $3 HKCU "${UNINST_KEY}" "DisplayVersion"
 StrCmp $3 "${BUILD_ID}" 0 keep_entry
 DeleteRegKey HKCU "${UNINST_KEY}"
 keep_entry:
 SetErrorLevel 0
SectionEnd
