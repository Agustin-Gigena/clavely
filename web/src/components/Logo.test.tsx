import { render } from "@testing-library/preact";
import { Logo } from "./Logo";

test("logo renders a labelled brand mark and wordmark", () => {
  const { getByLabelText, getByText } = render(<Logo />);
  expect(getByLabelText("clavely")).toBeTruthy();
  expect(getByText("clavely")).toBeTruthy();
});
