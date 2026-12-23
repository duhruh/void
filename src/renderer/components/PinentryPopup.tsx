import React from 'react';
import type { AppConfig } from '../../main/config';
import GatekeeperPopup from './GatekeeperPopup';

interface PinentryPopupProps {
  config: AppConfig;
}

/**
 * Backward-compatible wrapper rendering the unified Void Gatekeeper UI
 * adapted for legacy `window.pinentry` callers and tests.
 */
export default function PinentryPopup({ config }: PinentryPopupProps) {
  return <GatekeeperPopup config={config} preferLegacyApi />;
}
