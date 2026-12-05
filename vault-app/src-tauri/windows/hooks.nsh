; The stock uninstaller removes $APPDATA\${BUNDLEID} and
; $LOCALAPPDATA\${BUNDLEID} only when DeleteAppDataCheckboxState is 1.
; That checkbox starts unchecked. This hook forces it off so an uninstall
; does not remove the app data folder, even if the box is checked.
; .hushbox files live at the path the user chose and are not in either folder.
; This file does not write a startup entry. The template deletes
; HKCU\Software\Microsoft\Windows\CurrentVersion\Run\${PRODUCTNAME}
; if a previous install left one there.

!macro NSIS_HOOK_PREUNINSTALL
  StrCpy $DeleteAppDataCheckboxState 0
!macroend
