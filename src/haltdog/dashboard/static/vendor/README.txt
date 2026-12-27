three.min.js is three.js 0.188.0 (MIT, three-LICENSE.txt), cut down to what the agent office uses and served from
this computer: no CDN. A classic script, not a module, because Windows can serve .js as text/plain, which modules
refuse. To build it again, with three-entry.js in an empty folder:

  npm install three@0.188.0 esbuild@0.28.2
  npx esbuild three-entry.js --bundle --minify --format=iife --global-name=THREE --legal-comments=none \
    --banner:js="$(head -2 three.min.js)" --outfile=three.min.js
