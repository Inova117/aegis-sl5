/**
 * Exports any publication SVG figure as a clean archival-paper vector SVG or 2x Retina PNG.
 */
export function exportMonographSvg(svgEl: SVGSVGElement | null, filenameBase: string, format: 'svg' | 'png'): void {
  if (!svgEl) return;
  const clone = svgEl.cloneNode(true) as SVGSVGElement;
  clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');

  const bg = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
  bg.setAttribute('width', '100%');
  bg.setAttribute('height', '100%');
  bg.setAttribute('fill', '#FFFFFF');
  clone.insertBefore(bg, clone.firstChild);

  const serializer = new XMLSerializer();
  const svgStr = serializer.serializeToString(clone);

  if (format === 'svg') {
    const blob = new Blob([svgStr], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${filenameBase}.svg`;
    a.click();
    URL.revokeObjectURL(url);
    return;
  }

  const vb = svgEl.viewBox.baseVal;
  const width = (vb.width || 620) * 2;
  const height = (vb.height || 265) * 2;
  const img = new Image();
  const svgBlob = new Blob([svgStr], { type: 'image/svg+xml;charset=utf-8' });
  const url = URL.createObjectURL(svgBlob);
  img.onload = () => {
    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext('2d');
    if (ctx) {
      ctx.fillStyle = '#FFFFFF';
      ctx.fillRect(0, 0, width, height);
      ctx.drawImage(img, 0, 0, width, height);
      const a = document.createElement('a');
      a.href = canvas.toDataURL('image/png');
      a.download = `${filenameBase}.png`;
      a.click();
    }
    URL.revokeObjectURL(url);
  };
  img.src = url;
}
