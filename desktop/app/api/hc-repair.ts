/** Restarts the hc core when the client is at or above the floor but the core is not. */
export const HC_RESTART_COMMAND = "hc server restart";

/** The repair of an hc core below the repo-harness floor: update the client first (it restarts the core), else restart. */
export const hcRepairCommands = (min: string) =>
  [`hc update --version ${min}`, HC_RESTART_COMMAND] as const;
