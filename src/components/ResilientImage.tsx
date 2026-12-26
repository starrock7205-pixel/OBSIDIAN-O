import { ImgHTMLAttributes, useState } from 'react';
import { Shield } from 'lucide-react';

interface ResilientImageProps extends ImgHTMLAttributes<HTMLImageElement> {
  fallbackLabel?: string;
}

/**
 * Image wrapper enforcing zero-broken-image policy with a styled darkroom fallback
 * container if an asset ever fails to load.
 */
export function ResilientImage({
  fallbackLabel,
  className = '',
  alt = '',
  onError,
  ...props
}: ResilientImageProps) {
  const [failed, setFailed] = useState(false);

  if (failed) {
    return (
      <div
        role={alt ? 'img' : undefined}
        aria-label={alt || undefined}
        aria-hidden={alt ? undefined : true}
        className={`flex flex-col items-center justify-center bg-gradient-to-br from-[#0E0E12] via-[#15151B] to-[#060608] text-[#8C8982] ${className}`}
      >
        <Shield className="h-7 w-7 text-[#D4A95F]/45" />
        {fallbackLabel && (
          <span className="mt-2 font-mono text-[11px] tracking-[0.06em] text-[#B4B0A8]">
            {fallbackLabel}
          </span>
        )}
      </div>
    );
  }

  return (
    <img
      {...props}
      alt={alt}
      className={className}
      referrerPolicy="no-referrer"
      onError={(e) => {
        setFailed(true);
        onError?.(e);
      }}
    />
  );
}
