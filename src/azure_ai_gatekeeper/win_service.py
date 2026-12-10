"""Optional native pywin32 Windows Service wrapper.

For most deployments, running ``python -m azure_ai_gatekeeper service`` under NSSM
(via ``scripts/install-service-nssm.ps1``) is simpler because it requires zero
third-party packages in the LocalSystem Python environment.

If you prefer a native pywin32 service without NSSM, install ``pywin32`` and run:
    python -m azure_ai_gatekeeper.win_service install
    python -m azure_ai_gatekeeper.win_service start
"""

from __future__ import annotations

import logging
import sys

try:
    import servicemanager
    import win32event
    import win32service
    import win32serviceutil
except ImportError as exc:
    raise ImportError(
        "pywin32 is required only for native win32serviceutil mode. "
        "Otherwise use NSSM with scripts/install-service-nssm.ps1."
    ) from exc

from .config import load_config
from .proxy_service import MultiUserProxyServer


class AzureAIGatekeeperService(win32serviceutil.ServiceFramework):
    _svc_name_ = "AzureAIGatekeeper"
    _svc_display_name_ = "Azure AI Gatekeeper"
    _svc_description_ = (
        "Per-user Windows SID-isolated localhost proxy for Azure AI Gateway "
        "(injects per-user Microsoft Entra ID JWTs alongside harness API keys)."
    )

    def __init__(self, args) -> None:
        super().__init__(args)
        self._stop_handle = win32event.CreateEvent(None, 0, 0, None)
        self._proxy: MultiUserProxyServer | None = None

    def SvcStop(self) -> None:
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        if self._proxy is not None:
            self._proxy.stop()
        win32event.SetEvent(self._stop_handle)

    def SvcDoRun(self) -> None:
        servicemanager.LogMsg(
            servicemanager.EVENTLOG_INFORMATION_TYPE,
            servicemanager.PYS_SERVICE_STARTED,
            (self._svc_name_, ""),
        )
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        )
        cfg = load_config()
        self._proxy = MultiUserProxyServer(cfg)
        self._proxy.start()
        win32event.WaitForSingleObject(self._stop_handle, win32event.INFINITE)
        self._proxy.stop()


if __name__ == "__main__":
    if len(sys.argv) == 1:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(AzureAIGatekeeperService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        win32serviceutil.HandleCommandLine(AzureAIGatekeeperService)
