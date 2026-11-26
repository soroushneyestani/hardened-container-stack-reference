# Hardened Container Stack cover briefs

Both briefs use original diagrams and geometric shapes. Use the exact product name “Hardened Container Stack”. Use a white or very light background, blue for the main execution path and pink for verification accents. Keep short labels legible on a mobile preview and use a dark neutral for text. Use no external logos, product mascots, certification badges, or claims of absolute security.

## Cover A — Square 1:1

Create a square, for example 1080 × 1080 pixels, with the title centered in the top quarter. Use a white canvas with a subtle powder-blue grid. In the center, draw a thin line that connects two staggered build layers to a single blue container outline. Inside the outline, show a small executable block and a read-only lock at the filesystem boundary. Represent resource limits with three short blue bars near the boundary.

Use a pink pulse on the lower left to represent the HTTP healthcheck and a pink magnifying glass on the lower right to represent the image scan. Connect both through a light-blue line to the container. Use at most three short labels, such as “Build”, “Runtime” and “Verify”. Keep the title and main outline within a central crop-safe area. The lock represents a specific filesystem restriction.

Suggested alt text. A layered build feeds a restricted service container. A pulse and magnifying glass represent the healthcheck and image scan.

## Cover B — Landscape 2:1

Deliver the final design at exactly 1280 × 640 pixels. Use a white canvas with a faint blush line separating a typography area on the left from the diagram on the right. Set the product name in dark navy at the left, leaving generous margins. Use one continuous blue path on the right that moves from thin build layers to one compact container outline. Show the non-root identity and read-only filesystem as small access and lock symbols at the container boundary.

Split the verification end of the path into two pink signals. A heartbeat trace represents the HTTP probe. A document with a magnifying glass represents the vulnerability review. Use discreet blue tick marks for CPU, memory and PID limits. Keep labels and symbols large enough to survive a half-size preview. The diagram should read in sequence from build to constrained runtime to observed evidence.

Suggested alt text. Build layers feed a restricted runtime container, followed by symbols for service health and image scanning.
