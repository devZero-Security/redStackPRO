// A rows list opens at the height this browser last left it, and a drag on its
// corner is remembered. The height is this viewer's own: it never reaches the
// document, so nothing here should show up in an overlay.

import React, { useState } from "react";
import { beforeEach, describe, expect, test } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";

import SCHEMA from "../../src/redstackpro/schema/topology/0.7.0.json";
import GOAD from "../public/goad/goad.json";
import { Inspector } from "./Inspector.jsx";

const clone = (v) => JSON.parse(JSON.stringify(v));

function Panel({ seen }) {
  const [document, setDocument] = useState(() => clone(GOAD));
  return (
    <Inspector
      schema={SCHEMA}
      selection={{ type: "node", id: "castelblack" }}
      document={document}
      findings={[]}
      readOnly={false}
      onOverlayChange={(nodeId, overlay) => {
        seen?.push(overlay);
        setDocument((d) => ({
          ...d,
          nodes: d.nodes.map((n) => (n.id === nodeId ? { ...n, overlay } : n)),
        }));
      }}
      onRename={() => {}}
      onDelete={() => {}}
    />
  );
}

// The EXECUTE AS logins list: the one the Inspector renders for this node.
const rowsList = () => screen.getByText("NORTH\\samwell.tarly may impersonate sa").closest(".rg-vuln-rows");

describe("a rows list keeps the height this browser gave it", () => {
  beforeEach(() => window.localStorage.clear());

  test("it opens at the default when nothing is stored", () => {
    render(<Panel />);
    expect(rowsList().style.height).toBe("180px");
  });

  test("it opens at the stored height", () => {
    window.localStorage.setItem("rsp.listHeights", JSON.stringify({ vulnRows: 420 }));
    render(<Panel />);
    expect(rowsList().style.height).toBe("420px");
  });

  test("a drag is stored, and survives a render that would have put it back", () => {
    const seen = [];
    render(<Panel seen={seen} />);
    const list = rowsList();
    list.style.height = "360px";
    global.resizeObserved(list);
    expect(JSON.parse(window.localStorage.getItem("rsp.listHeights")).vulnRows).toBe(360);

    // Any edit re-renders the form. Before the state went with it, React put the
    // old inline height back and the list snapped closed under the pointer.
    fireEvent.change(screen.getByRole("combobox", { name: "EXECUTE AS logins new login" }), {
      target: { value: "NORTH\\hodor" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add to EXECUTE AS logins" }));
    expect(rowsList().style.height).toBe("360px");
  });

  test("a drag past the limits is held at them", () => {
    render(<Panel />);
    const list = rowsList();
    list.style.height = "20px";
    global.resizeObserved(list);
    expect(JSON.parse(window.localStorage.getItem("rsp.listHeights")).vulnRows).toBe(90);
  });

  test("the height never reaches the document", () => {
    const seen = [];
    render(<Panel seen={seen} />);
    const list = rowsList();
    list.style.height = "300px";
    global.resizeObserved(list);
    expect(seen).toEqual([]);
  });
});
