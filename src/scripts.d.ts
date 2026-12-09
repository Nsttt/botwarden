// Platform helper scripts, imported as text and embedded in compiled binaries.
declare module "*.jxa" {
  const source: string
  export default source
}
declare module "*.ps1" {
  const source: string
  export default source
}
