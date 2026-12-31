/** Closes a dialog on a click next to it, in browsers that do not do that themselves. */
export function closeOutside(dialog: HTMLDialogElement): void {
  if ('closedBy' in HTMLDialogElement.prototype) return;
  let downOutside = false;
  const outside = (e: PointerEvent) => {
    const r = dialog.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };
  dialog.addEventListener('pointerdown', (e) => {
    downOutside = outside(e);
  });
  dialog.addEventListener('pointerup', (e) => {
    if (downOutside && outside(e)) dialog.close();
  });
}
