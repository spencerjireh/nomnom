import { describe, expect, it } from "vitest";
import { guessDeviceName } from "../src/util/device";

describe("guessDeviceName", () => {
  it("names the device after its system and browser", () => {
    expect(
      guessDeviceName("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1"),
    ).toBe("iPhone Safari");
    expect(
      guessDeviceName("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"),
    ).toBe("Mac Chrome");
    expect(
      guessDeviceName("Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36"),
    ).toBe("Android Chrome");
    expect(guessDeviceName("Mozilla/5.0 (Windows NT 10.0; rv:133.0) Gecko/20100101 Firefox/133.0")).toBe(
      "Windows Firefox",
    );
    expect(guessDeviceName("something else")).toBe("Web browser");
  });
});
