// The containers of the Scan screen on a fake document, as index.html has them,
// and sample places. Shared by the tests of the controller. Not a test file.

import { createDocument } from "./fake-dom.js";

export const QUICK = [
    { path: "C:\\Users\\Meera\\Downloads", label: "Downloads" },
    { path: "C:\\Users\\Meera\\Desktop", label: "Desktop" },
    { path: "C:\\Users\\Meera\\Documents", label: "Documents" },
];
export const FULL = [...QUICK, { path: "C:\\", label: "C:" }, { path: "D:\\", label: "D:" }];

export function scanPage() {
    const doc = createDocument();
    const make = (tag, id) => {
        const el = doc.createElement(tag);
        el.id = id;
        doc.body.append(el);
        return el;
    };
    const mode = make("div", "sc-mode");
    for (const m of ["quick", "full", "custom"]) {
        const b = doc.createElement("button");
        b.setAttribute("data-mode", m);
        mode.append(b);
    }
    const els = {
        mode, targets: make("div", "sc-targets"), go: make("button", "sc-go"), side: make("div", "sc-side"),
        headline: make("h1", "sc-headline"), lines: make("div", "sc-lines"), banner: make("div", "sc-banner"),
        scrim: make("div", "sc-scrim"), progress: make("div", "sc-progress"), chips: make("div", "sc-chips"), list: make("ul", "sc-list"), detail: make("div", "sc-detail"),
    };
    return { doc, els };
}

// A stand-in for Tauri's invoke: answers from a table of commands and records
// every call. A value that is a function is called with the arguments.
export function fakeInvoke(answers) {
    const calls = [];
    const invoke = async (command, args) => {
        calls.push([command, args]);
        if (!(command in answers)) throw `no answer for ${command}`;
        const answer = answers[command];
        return typeof answer === "function" ? answer(args) : answer;
    };
    return { invoke, calls };
}

export const tick = () => new Promise(resolve => setTimeout(resolve, 0));
