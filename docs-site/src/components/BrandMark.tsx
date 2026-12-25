interface BrandMarkProps {
  size?: number;
  class?: string;
}

export function BrandMark(props: BrandMarkProps) {
  const size = () => props.size ?? 20;
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 128 128"
      width={size()}
      height={size()}
      class={props.class ?? 'brand-mark'}
      aria-hidden="true"
    >
      <path
        fill="currentColor"
        d="M 95.20 24.93 A 50.0 50.0 0 1 0 111.98 49.92 A 15.5 15.5 0 0 1 104.86 54.37 A 34.5 34.5 0 1 1 89.43 28.65 A 15.5 15.5 0 0 1 95.20 24.93 Z"
      />
    </svg>
  );
}
