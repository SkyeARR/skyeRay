//! Compiled-in page assets. Served only from `/assets/<name>`.

pub(crate) struct Asset {
    pub(crate) mime: &'static str,
    pub(crate) bytes: &'static [u8],
}

macro_rules! asset {
    ($mime:expr, $path:expr) => {
        Asset {
            mime: $mime,
            bytes: include_bytes!($path),
        }
    };
}

pub(crate) fn get(name: &str) -> Option<Asset> {
    Some(match name {
        "app.js" => asset!("text/javascript; charset=utf-8", "../../dashboard/app.js"),
        "tunnel.js" => asset!("text/javascript; charset=utf-8", "../../dashboard/tunnel.js"),
        "flat.js" => asset!("text/javascript; charset=utf-8", "../../dashboard/flat.js"),
        "dom.js" => asset!("text/javascript; charset=utf-8", "../../dashboard/dom.js"),
        "app.css" => asset!("text/css; charset=utf-8", "../../dashboard/app.css"),
        "three.module.js" => asset!(
            "text/javascript; charset=utf-8",
            "../../dashboard/vendor/three/three.module.js"
        ),
        "three.core.js" => asset!(
            "text/javascript; charset=utf-8",
            "../../dashboard/vendor/three/three.core.js"
        ),
        "OrbitControls.js" => asset!(
            "text/javascript; charset=utf-8",
            "../../dashboard/vendor/three/examples/jsm/controls/OrbitControls.js"
        ),
        "EffectComposer.js" => asset!(
            "text/javascript; charset=utf-8",
            "../../dashboard/vendor/three/examples/jsm/postprocessing/EffectComposer.js"
        ),
        "Pass.js" => asset!(
            "text/javascript; charset=utf-8",
            "../../dashboard/vendor/three/examples/jsm/postprocessing/Pass.js"
        ),
        "RenderPass.js" => asset!(
            "text/javascript; charset=utf-8",
            "../../dashboard/vendor/three/examples/jsm/postprocessing/RenderPass.js"
        ),
        "ShaderPass.js" => asset!(
            "text/javascript; charset=utf-8",
            "../../dashboard/vendor/three/examples/jsm/postprocessing/ShaderPass.js"
        ),
        "MaskPass.js" => asset!(
            "text/javascript; charset=utf-8",
            "../../dashboard/vendor/three/examples/jsm/postprocessing/MaskPass.js"
        ),
        "UnrealBloomPass.js" => asset!(
            "text/javascript; charset=utf-8",
            "../../dashboard/vendor/three/examples/jsm/postprocessing/UnrealBloomPass.js"
        ),
        "CopyShader.js" => asset!(
            "text/javascript; charset=utf-8",
            "../../dashboard/vendor/three/examples/jsm/shaders/CopyShader.js"
        ),
        "LuminosityHighPassShader.js" => asset!(
            "text/javascript; charset=utf-8",
            "../../dashboard/vendor/three/examples/jsm/shaders/LuminosityHighPassShader.js"
        ),
        "ibm-plex-mono-latin-400.woff2" => asset!(
            "font/woff2",
            "../../dashboard/fonts/ibm-plex-mono-latin-400.woff2"
        ),
        "public-sans-latin-400.woff2" => asset!(
            "font/woff2",
            "../../dashboard/fonts/public-sans-latin-400.woff2"
        ),
        _ => return None,
    })
}

pub(crate) fn names() -> &'static [&'static str] {
    &[
        "app.js",
        "tunnel.js",
        "flat.js",
        "dom.js",
        "app.css",
        "three.module.js",
        "three.core.js",
        "OrbitControls.js",
        "EffectComposer.js",
        "Pass.js",
        "RenderPass.js",
        "ShaderPass.js",
        "MaskPass.js",
        "UnrealBloomPass.js",
        "CopyShader.js",
        "LuminosityHighPassShader.js",
        "ibm-plex-mono-latin-400.woff2",
        "public-sans-latin-400.woff2",
    ]
}
