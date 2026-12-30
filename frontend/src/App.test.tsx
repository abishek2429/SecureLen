import { renderToStaticMarkup } from "react-dom/server";
import { expect, it } from "vitest";
import App from "./App";

it("identifies the project and its current scope", () => {
	const text = renderToStaticMarkup(<App />).replace(/<[^>]+>/g, "");
	expect(text).toContain("SecureLen");
	expect(text).toContain("Scanning unavailable");
});
