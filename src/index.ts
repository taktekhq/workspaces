import { createWorkspaceWorker } from "./core/index";
import { cloudflareProvider, filesProvider, githubProvider, stripeProvider } from "./providers/index";

export default createWorkspaceWorker({
  serverName: "agent-workspace",
  serverVersion: "1.0.0",
  providers: [filesProvider, githubProvider, cloudflareProvider, stripeProvider],
});
