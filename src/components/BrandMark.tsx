import obsidianLogoImg from '../assets/images/obsidian_logo_mark_1798304755136.jpg';

interface BrandMarkProps {
  size?: number;
  className?: string;
}

/**
 * Sovereign OBSIDIAN-0 emblem — octagonal aperture ring with diagonal
 * optical slash, blended seamlessly into matte obsidian surfaces.
 */
export function BrandMark({ size = 28, className = '' }: BrandMarkProps) {
  return (
    <span
      className={`inline-flex shrink-0 items-center justify-center overflow-hidden ${className}`}
      style={{ width: size, height: size }}
      aria-hidden="true"
    >
      <img
        src={obsidianLogoImg}
        alt=""
        width={size}
        height={size}
        className="h-full w-full scale-[1.42] object-cover object-center mix-blend-lighten select-none"
        draggable={false}
      />
    </span>
  );
}
