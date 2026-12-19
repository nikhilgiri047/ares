/**
 * Force-Directed Graph Layout - Physics-based graph layout.
 * World-first: Force-directed layout for attack graphs.
 */

class ForceGraphLayout {
  /**
   * Create force-directed layout.
   * @param {Object} graphData - Graph data
   * @param {Object} options - Layout options
   */
  constructor(graphData, options = {}) {
    this.graphData = graphData;
    this.nodes = graphData.nodes.map(n => ({ ...n, x: 0, y: 0, vx: 0, vy: 0 }));
    this.edges = graphData.edges || [];

    this.options = {
      iterations: 100,
      repulsion: 1000,
      attraction: 0.1,
      damping: 0.85,
      centerForce: 0.01,
      ...options
    };
  }

  /**
   * Run the force-directed layout simulation.
   * @returns {Object} Layout results with node positions
   */
  compute() {
    // Initialize random positions
    this.nodes.forEach(node => {
      node.x = (Math.random() - 0.5) * 100;
      node.y = (Math.random() - 0.5) * 100;
    });

    // Run simulation
    for (let i = 0; i < this.options.iterations; i++) {
      this.step();
    }

    return {
      nodes: this.nodes.map(n => ({
        id: n.id,
        x: n.x,
        y: n.y,
        ...n
      })),
      edges: this.edges
    };
  }

  /**
   * Single simulation step.
   */
  step() {
    // Apply repulsion between all nodes
    for (let i = 0; i < this.nodes.length; i++) {
      for (let j = i + 1; j < this.nodes.length; j++) {
        const nodeA = this.nodes[i];
        const nodeB = this.nodes[j];

        const dx = nodeA.x - nodeB.x;
        const dy = nodeA.y - nodeB.y;
        const distance = Math.sqrt(dx * dx + dy * dy) || 1;

        const force = this.options.repulsion / (distance * distance);
        const fx = (dx / distance) * force;
        const fy = (dy / distance) * force;

        nodeA.vx += fx;
        nodeA.vy += fy;
        nodeB.vx -= fx;
        nodeB.vy -= fy;
      }
    }

    // Apply attraction along edges
    this.edges.forEach(edge => {
      const nodeA = this.nodes.find(n => n.id === edge.from);
      const nodeB = this.nodes.find(n => n.id === edge.to);

      if (nodeA && nodeB) {
        const dx = nodeB.x - nodeA.x;
        const dy = nodeB.y - nodeA.y;
        const distance = Math.sqrt(dx * dx + dy * dy) || 1;

        const force = (distance - 30) * this.options.attraction;
        const fx = (dx / distance) * force;
        const fy = (dy / distance) * force;

        nodeA.vx += fx;
        nodeA.vy += fy;
        nodeB.vx -= fx;
        nodeB.vy -= fy;
      }
    });

    // Apply center force
    this.nodes.forEach(node => {
      node.vx -= node.x * this.options.centerForce;
      node.vy -= node.y * this.options.centerForce;
    });

    // Update positions with damping
    this.nodes.forEach(node => {
      node.vx *= this.options.damping;
      node.vy *= this.options.damping;
      node.x += node.vx;
      node.y += node.vy;
    });
  }

  /**
   * Get 3D positions from 2D layout.
   * @returns {Array} Array of 3D positions
   */
  get3DPositions() {
    return this.nodes.map(node => ({
      id: node.id,
      x: node.x,
      y: (node.severity === 'critical' ? 20 : node.severity === 'high' ? 10 : 0),
      z: node.y
    }));
  }
}

export default ForceGraphLayout;
