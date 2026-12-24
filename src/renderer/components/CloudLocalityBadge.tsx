import React from 'react';
import { Chip, type SxProps, type Theme } from '@mui/material';
import CloudOutlinedIcon from '@mui/icons-material/CloudOutlined';

export interface CloudLocalityBadgeProps {
  /** Renders only when a cloud provider is active for opted-in Tier-2 tasks. */
  cloudActive: boolean;
  size?: 'small' | 'medium';
  sx?: SxProps<Theme>;
}

/**
 * Persistent locality indicator shown whenever Tier-2 sanitized cloud AI egress
 * is enabled and active (RFC 0002 / Decision #5).
 */
export default function CloudLocalityBadge({
  cloudActive,
  size = 'small',
  sx,
}: CloudLocalityBadgeProps) {
  if (!cloudActive) {
    return null;
  }

  return (
    <Chip
      size={size}
      role="status"
      aria-label="Cloud · Tier-2 Sanitized"
      data-testid="cloud-locality-badge"
      icon={<CloudOutlinedIcon sx={{ fontSize: size === 'small' ? 14 : 16 }} />}
      label="Cloud · Tier-2 Sanitized"
      variant="outlined"
      sx={[
        {
          fontWeight: 600,
          letterSpacing: '0.01em',
          color: 'var(--color-warning, #f59e0b)',
          borderColor: 'var(--color-warning, #f59e0b)',
          backgroundColor: 'rgba(245, 158, 11, 0.12)',
          '& .MuiChip-icon': {
            color: 'inherit',
          },
          '& .MuiChip-label': {
            px: size === 'small' ? 1 : 1.25,
          },
        },
        ...(Array.isArray(sx) ? sx : sx ? [sx] : []),
      ]}
    />
  );
}
