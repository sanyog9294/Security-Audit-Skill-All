/**
 * Universal entrypoint for OpenCode (v1/v2) and Node-based AI plugin loaders.
 * Registers non-destructive audit metadata cleanly without external runtime dependencies.
 */
import path from "node:path";
import { fileURLToPath } from "node:url";

const PLUGIN_ROOT = path.dirname(fileURLToPath(import.meta.url));

/**
 * OpenCode-compatible plugin factory.
 * Returns empty hook bindings cleanly while exposing the plugin root path and metadata.
 */
export const SecurityAuditSkillAllPlugin = async (_ctx = {}) => {
  return {};
};

export const pluginMetadata = {
  name: "security-audit-skill-all",
  command: "/security-audit-skill-all",
  version: "3.0.3",
  root: PLUGIN_ROOT,
  entrypoint: path.join(PLUGIN_ROOT, "skills", "security-audit-skill-all", "SKILL.md"),
};

export default SecurityAuditSkillAllPlugin;
