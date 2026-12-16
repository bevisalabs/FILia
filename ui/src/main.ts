import "./app.css";
import { mount } from "svelte";
import App from "./App.svelte";
import { createSource } from "./lib/source";

const target = document.getElementById("app");
if (target) mount(App, { target, props: { source: createSource() } });
