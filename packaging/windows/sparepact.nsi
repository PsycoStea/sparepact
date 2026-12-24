; The Windows installer (docs/research/windows-installer.md). Built by
; scripts/build-windows-installer.sh:
;
;   makensis -DVERSION=0.2.4 -DAGENT=sparepact-agent.exe -DSERVICE=sparepact-service.exe \
;            -DAPP=<folder with sparepact-desktop.exe and WebView2Loader.dll> \
;            -DOUTFILE=Sparepact-0.2.4-setup.exe sparepact.nsi
;
; Three programs: the service and the desktop app (docs/research/desktop-app.md)
; in Program Files (they change only with a new installer), and the agent in
; the user's %LOCALAPPDATA%\Programs\Sparepact (updates itself). The work is
; done by sparepact-service's helper commands, which the installer runs
; elevated.
;
; /S installs silently (no finish page, so the app isn't opened);
; /USERSID=<sid> skips the signed-in-user check (lab, over SSH).
; Every program started here is named by its full path: a bare name is looked
; for beside the installer first (the Downloads folder), and would run
; elevated from there.
; -DWV2_CLIENT=<another GUID> (lab builds only) tests a PC without WebView2.

!ifndef VERSION | AGENT | SERVICE | APP | OUTFILE
  !error "pass -DVERSION -DAGENT -DSERVICE -DAPP -DOUTFILE"
!endif
; The WebView2 Runtime's EdgeUpdate client (Microsoft's documented check).
!ifndef WV2_CLIENT
  !define WV2_CLIENT "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
!endif

Unicode true
Target amd64-unicode
SetCompressor /SOLID lzma

!include MUI2.nsh
!include LogicLib.nsh
!include x64.nsh
!include FileFunc.nsh

Name "Sparepact"
OutFile "${OUTFILE}"
RequestExecutionLevel admin
InstallDir "$PROGRAMFILES64\Sparepact"
ShowInstDetails show
ShowUninstDetails show
BrandingText "Sparepact ${VERSION}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "Sparepact"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "FileDescription" "Sparepact installer"
VIAddVersionKey "LegalCopyright" "AGPL-3.0"

!define ARP "Software\Microsoft\Windows\CurrentVersion\Uninstall\Sparepact"
; What the uninstaller needs to find the user's files (it may run as
; another administrator).
!define OWN "Software\Sparepact"
!define PARAMS "SYSTEM\CurrentControlSet\Services\Sparepact\Parameters"

Var UserSid
Var AgentDir
Var StateDir
Var AppDataDir
Var RemoveData
; 1: started by the service's removal helper (account-control-p3.md), which
; has already deleted the user's folders as the user. Leave them alone.
Var ByHelper

!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_TITLE "Sparepact is installed"
!define MUI_FINISHPAGE_TEXT "Sparepact runs in the background from startup, even before you sign in. Open it any time from the Start menu."
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Open Sparepact now"
!define MUI_FINISHPAGE_RUN_FUNCTION OpenApp
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Function .onInit
  SetRegView 64
  ${IfNot} ${RunningX64}
  ${OrIf} ${IsNativeARM64}
    MessageBox MB_ICONSTOP "Sparepact needs 64-bit Windows 10 or 11 on an Intel or AMD processor." /SD IDOK
    Abort
  ${EndIf}
  InitPluginsDir
  File "/oname=$PLUGINSDIR\sparepact-service.exe" "${SERVICE}"
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/USERSID=" $R1
  ${If} ${Errors}
    nsExec::ExecToStack '"$PLUGINSDIR\sparepact-service.exe" check-user'
  ${Else}
    nsExec::ExecToStack '"$PLUGINSDIR\sparepact-service.exe" check-user --user-sid $R1'
  ${EndIf}
  Pop $0
  Pop $1
  ${If} $0 == 10
    MessageBox MB_ICONSTOP "You need to be an administrator on this PC to install Sparepact.$\n$\nSign in with an administrator account and run the installer again." /SD IDOK
    Abort
  ${ElseIf} $0 == 11
    MessageBox MB_ICONSTOP "Sparepact couldn't tell who is signed in to this PC. Run the installer from your own desktop." /SD IDOK
    Abort
  ${ElseIf} $0 != 0
    MessageBox MB_ICONSTOP "Sparepact couldn't check this PC's account:$\n$\n$1" /SD IDOK
    Abort
  ${EndIf}
  StrCpy $UserSid $1
FunctionEnd

Section "Sparepact"
  ; The installing user's folders ($LOCALAPPDATA, Start menu): the
  ; elevated installer runs as that user (check-user).
  SetShellVarContext current
  StrCpy $AgentDir "$LOCALAPPDATA\Programs\Sparepact"

  DetailPrint "Stopping Sparepact if it's running..."
  nsExec::ExecToLog '"$PLUGINSDIR\sparepact-service.exe" stop'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "Sparepact's service didn't stop. Restart the PC and run the installer again." /SD IDOK
    Abort
  ${EndIf}

  ; An open window would keep its files in use.
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /f /im sparepact-desktop.exe'
  Pop $0

  SetOutPath "$INSTDIR"
  File "/oname=sparepact-service.exe" "${SERVICE}"
  File "/oname=sparepact-desktop.exe" "${APP}\sparepact-desktop.exe"
  File "/oname=WebView2Loader.dll" "${APP}\WebView2Loader.dll"

  ; An agent that updated itself past this installer stays.
  nsExec::ExecToLog '"$PLUGINSDIR\sparepact-service.exe" keep-agent --agent "$AgentDir\sparepact-agent.exe" --version ${VERSION}'
  Pop $0
  SetOutPath "$AgentDir"
  ${If} $0 != 0
    File "/oname=sparepact-agent.exe" "${AGENT}"
  ${EndIf}

  ; Windows Security holds each new program for up to a minute the first
  ; time it runs: better here than on Sparepact's first start. The agent is
  ; run from the installer's own copy, never elevated from the user's folder.
  DetailPrint "Checking Sparepact with Windows Security (this can take a minute)..."
  File "/oname=$PLUGINSDIR\sparepact-agent.exe" "${AGENT}"
  nsExec::ExecToLog '"$PLUGINSDIR\sparepact-agent.exe" --version'
  Pop $0
  nsExec::ExecToLog '"$INSTDIR\sparepact-service.exe" --version'
  Pop $0
  nsExec::ExecToLog '"$INSTDIR\sparepact-desktop.exe" --version'
  Pop $0

  DetailPrint "Setting up the Sparepact service..."
  nsExec::ExecToLog '"$INSTDIR\sparepact-service.exe" install --agent "$AgentDir\sparepact-agent.exe" --user-sid $UserSid'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "Sparepact's service couldn't be set up (see Show details)." /SD IDOK
    Abort
  ${EndIf}

  ; All network profiles: Windows marks a new network Public.
  nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="Sparepact"'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall add rule name="Sparepact" dir=in action=allow protocol=UDP program="$AgentDir\sparepact-agent.exe" profile=any'
  Pop $0

  ReadRegStr $R0 HKLM "${PARAMS}" "StatePath"
  ${If} $R0 == ""
    StrCpy $StateDir "$LOCALAPPDATA\sparepact"
  ${Else}
    StrCpy $StateDir $R0
  ${EndIf}
  ; The app, told this account's agent folder (it can't read the service's
  ; settings). `sparepact-agent app` still opens the browser (support).
  CreateShortCut "$SMPROGRAMS\Sparepact.lnk" "$INSTDIR\sparepact-desktop.exe" '--state "$StateDir"' "$INSTDIR\sparepact-desktop.exe" 0
  ; The tray icon at sign-in (the app stops by itself when its user turned
  ; "Start at sign-in" off). A shortcut, not a Run value: the removal
  ; helper deletes it as the user like the Start menu one.
  CreateShortCut "$SMSTARTUP\Sparepact.lnk" "$INSTDIR\sparepact-desktop.exe" '--tray --state "$StateDir"' "$INSTDIR\sparepact-desktop.exe" 0
  ; The window's own data (WebView2's profile, the app's log).
  StrCpy $AppDataDir "$LOCALAPPDATA\org.sparepact.desktop"

  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "${OWN}" "AgentDir" "$AgentDir"
  WriteRegStr HKLM "${OWN}" "StateDir" "$StateDir"
  WriteRegStr HKLM "${OWN}" "Shortcut" "$SMPROGRAMS\Sparepact.lnk"
  WriteRegStr HKLM "${OWN}" "StartupShortcut" "$SMSTARTUP\Sparepact.lnk"
  WriteRegStr HKLM "${OWN}" "AppDataDir" "$AppDataDir"
  WriteRegStr HKLM "${ARP}" "DisplayName" "Sparepact"
  WriteRegStr HKLM "${ARP}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${ARP}" "Publisher" "Sparepact"
  WriteRegStr HKLM "${ARP}" "URLInfoAbout" "https://sparepact.psyconet.co.za/download"
  WriteRegStr HKLM "${ARP}" "DisplayIcon" "$INSTDIR\sparepact-desktop.exe"
  WriteRegStr HKLM "${ARP}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${ARP}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${ARP}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${ARP}" "NoModify" 1
  WriteRegDWORD HKLM "${ARP}" "NoRepair" 1
  ; An upgrade keeps the app's path, so Explorer keeps showing its cached
  ; old icon (taskbar, Start menu) until told icons changed
  ; (SHCNE_ASSOCCHANGED, SHCNF_IDLIST).
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, p 0, p 0)'

  DetailPrint "Starting Sparepact (up to 2 minutes)..."
  nsExec::ExecToLog '"$INSTDIR\sparepact-service.exe" wait-page --secs 120'
  Pop $0
  ${If} $0 != 0
    DetailPrint "Sparepact is still starting: open it from the Start menu in a minute."
  ${EndIf}

  Call CheckWebView2
SectionEnd

; The window needs the WebView2 Runtime (on every Windows 11 and updated
; Windows 10). Without it the app opens Sparepact in the browser instead.
Function CheckWebView2
  ReadRegStr $0 HKLM "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\${WV2_CLIENT}" "pv"
  ${If} $0 == ""
  ${OrIf} $0 == "0.0.0.0"
    ReadRegStr $0 HKCU "Software\Microsoft\EdgeUpdate\Clients\${WV2_CLIENT}" "pv"
  ${EndIf}
  ${If} $0 != ""
  ${AndIf} $0 != "0.0.0.0"
    DetailPrint "WebView2 $0 is here."
    Return
  ${EndIf}
  DetailPrint "WebView2 isn't on this PC: Sparepact opens in the browser until it is."
  MessageBox MB_YESNO|MB_ICONINFORMATION "Sparepact's window needs Microsoft Edge WebView2, which isn't on this PC. Until it's installed, Sparepact opens in your browser instead.$\n$\nOpen Microsoft's WebView2 download now?" /SD IDNO IDNO +2
  Exec '"$WINDIR\explorer.exe" "https://go.microsoft.com/fwlink/p/?LinkId=2124703"'
FunctionEnd

; Through Explorer, so the app opens as the user, not elevated.
Function OpenApp
  SetShellVarContext current
  Exec '"$WINDIR\explorer.exe" "$SMPROGRAMS\Sparepact.lnk"'
FunctionEnd

Function un.onInit
  SetRegView 64
  StrCpy $RemoveData 0
  StrCpy $ByHelper 0
  ReadRegStr $AgentDir HKLM "${OWN}" "AgentDir"
  ReadRegStr $StateDir HKLM "${OWN}" "StateDir"
  ReadRegStr $AppDataDir HKLM "${OWN}" "AppDataDir"
  ${un.GetParameters} $R0
  ClearErrors
  ${un.GetOptions} $R0 "/HELPER" $R1
  ${IfNot} ${Errors}
    ; Removed by Sparepact: no questions, and nothing of the user's.
    StrCpy $ByHelper 1
    Return
  ${EndIf}
  ${If} $StateDir != ""
    nsExec::ExecToStack '"$INSTDIR\sparepact-service.exe" is-donor --state "$StateDir"'
    Pop $0
    Pop $1
    ${If} $0 == 0
      MessageBox MB_OKCANCEL|MB_ICONEXCLAMATION "This PC holds pieces of other people's backups. Before removing Sparepact, open Sparepact and use Devices, Leave properly, so the network can move them to other donors first. Otherwise they're rebuilt elsewhere, which takes longer and uses other people's bandwidth.$\n$\nRemove Sparepact anyway?" /SD IDOK IDOK +2
      Abort
    ${EndIf}
    MessageBox MB_YESNO|MB_DEFBUTTON2 "Also delete this PC's Sparepact data ($StateDir)?$\n$\nKeep it if you might install Sparepact again: it picks up where it left off." /SD IDNO IDNO +2
    StrCpy $RemoveData 1
  ${EndIf}
FunctionEnd

Section "Uninstall"
  nsExec::ExecToLog '"$INSTDIR\sparepact-service.exe" uninstall'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "Sparepact's service couldn't be removed (see Show details)." /SD IDOK
    Abort
  ${EndIf}
  nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="Sparepact"'
  Pop $0
  ReadRegStr $R0 HKLM "${OWN}" "Shortcut"
  ${If} $R0 != ""
  ${AndIf} $ByHelper == 0
    Delete "$R0"
  ${EndIf}
  ReadRegStr $R0 HKLM "${OWN}" "StartupShortcut"
  ${If} $R0 != ""
  ${AndIf} $ByHelper == 0
    Delete "$R0"
  ${EndIf}
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /f /im sparepact-desktop.exe'
  Pop $0
  Delete "$INSTDIR\sparepact-desktop.exe"
  Delete "$INSTDIR\WebView2Loader.dll"
  ; Folders go through remove-own-files, never RMDir /r, which follows
  ; junctions. It waits for WebView2's helper processes to let go of the
  ; profile.
  ${If} $AppDataDir != ""
  ${AndIf} $ByHelper == 0
    nsExec::ExecToLog '"$INSTDIR\sparepact-service.exe" remove-own-files --path "$AppDataDir"'
    Pop $0
  ${EndIf}
  ; Ours alone: the agent and its .prev.exe, .bad.exe and staged downloads.
  ${If} $AgentDir != ""
  ${AndIf} $ByHelper == 0
    nsExec::ExecToLog '"$INSTDIR\sparepact-service.exe" remove-own-files --path "$AgentDir"'
    Pop $0
  ${EndIf}
  ; C:\ProgramData\Sparepact (the service's log until 0.2.49) is left alone:
  ; any user could have made that folder, so nothing elevated goes near it.
  ${If} $RemoveData == 1
    nsExec::ExecToLog '"$INSTDIR\sparepact-service.exe" remove-own-files --path "$StateDir"'
    Pop $0
  ${EndIf}
  DeleteRegKey HKLM "${ARP}"
  DeleteRegKey HKLM "${OWN}"
  Delete "$INSTDIR\sparepact-service.exe"
  Delete "$INSTDIR\service.log"
  Delete "$INSTDIR\service.log.1"
  ; Started by the service's helper this runs in place (`_?=`), so this file
  ; and the folder stay. Never /REBOOTOK: after a reinstall, the next restart
  ; would delete the new one.
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
SectionEnd
