/**
 * Split `frames` frames into about `workers` parts of the same length, as [first, last]. Motion Canvas does not know the
 * previous scene when it starts inside a transition, and fades in from black; `transitions` are their [first, last].
 */
export function split(frames, workers, transitions) {
  const size = Math.ceil(frames / workers);
  const starts = Array.from({ length: Math.ceil(frames / size) }, (_, i) => {
    const start = i * size;
    const inside = transitions.find(([first, last]) => start >= first && start <= last);
    return inside ? inside[1] + 1 : start;
  });
  return starts.map((start, i) => [start, (starts[i + 1] ?? frames) - 1]);
}
