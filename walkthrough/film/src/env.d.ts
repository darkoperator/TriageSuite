/// <reference types="vite/client" />
/// <reference types="@motion-canvas/core/project" />

declare module "*?project" {
  const project: import("@motion-canvas/core").Project;
  export default project;
}
