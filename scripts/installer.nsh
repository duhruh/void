!macro customUnInstall
  ${ifNot} ${isUpdated}
    IfFileExists "$LOCALAPPDATA\Void\pinentry\pinentry-void.exe" 0 +4
      nsExec::ExecToLog '"$LOCALAPPDATA\Void\pinentry\pinentry-void.exe" --cleanup-uninstall'
      Delete "$LOCALAPPDATA\Void\pinentry\pinentry-void.exe"
      RMDir "$LOCALAPPDATA\Void\pinentry"
  ${endIf}
!macroend
