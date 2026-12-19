/**
 * Graph Controls - UI controls for graph visualization.
 * World-first: Interactive controls for attack graph exploration.
 */

class GraphControls {
  /**
   * Create graph controls.
   * @param {HTMLElement} container - Container element
   * @param {AttackGraph3D} graph3D - 3D graph instance
   */
  constructor(container, graph3D) {
    this.container = container;
    this.graph3D = graph3D;
    this.filters = {
      severity: 'all',
      type: 'all'
    };

    this.createControls();
  }

  /**
   * Create control UI.
   */
  createControls() {
    const controlsDiv = document.createElement('div');
    controlsDiv.className = 'graph-controls';
    controlsDiv.style.cssText = `
      position: absolute;
      top: 20px;
      right: 20px;
      background: rgba(0, 0, 0, 0.8);
      padding: 20px;
      border-radius: 10px;
      color: white;
      font-family: Arial, sans-serif;
      z-index: 1000;
    `;

    // Title
    const title = document.createElement('h3');
    title.textContent = 'Attack Graph Controls';
    title.style.marginTop = '0';
    controlsDiv.appendChild(title);

    // Severity filter
    const severityLabel = document.createElement('label');
    severityLabel.textContent = 'Severity Filter:';
    severityLabel.style.display = 'block';
    severityLabel.style.marginTop = '10px';
    controlsDiv.appendChild(severityLabel);

    const severitySelect = document.createElement('select');
    severitySelect.style.cssText = 'width: 100%; padding: 5px; margin-top: 5px;';
    severitySelect.innerHTML = `
      <option value="all">All Severities</option>
      <option value="critical">Critical</option>
      <option value="high">High</option>
      <option value="medium">Medium</option>
      <option value="low">Low</option>
    `;
    severitySelect.addEventListener('change', (e) => {
      this.filters.severity = e.target.value;
      this.applyFilters();
    });
    controlsDiv.appendChild(severitySelect);

    // Layout buttons
    const layoutLabel = document.createElement('label');
    layoutLabel.textContent = 'Layout:';
    layoutLabel.style.display = 'block';
    layoutLabel.style.marginTop = '15px';
    controlsDiv.appendChild(layoutLabel);

    const layoutButtons = document.createElement('div');
    layoutButtons.style.cssText = 'display: flex; gap: 5px; margin-top: 5px;';

    const circleBtn = document.createElement('button');
    circleBtn.textContent = 'Circle';
    circleBtn.style.cssText = 'flex: 1; padding: 5px;';
    circleBtn.addEventListener('click', () => this.applyLayout('circle'));
    layoutButtons.appendChild(circleBtn);

    const forceBtn = document.createElement('button');
    forceBtn.textContent = 'Force';
    forceBtn.style.cssText = 'flex: 1; padding: 5px;';
    forceBtn.addEventListener('click', () => this.applyLayout('force'));
    layoutButtons.appendChild(forceBtn);

    controlsDiv.appendChild(layoutButtons);

    // View controls
    const viewLabel = document.createElement('label');
    viewLabel.textContent = 'View:';
    viewLabel.style.display = 'block';
    viewLabel.style.marginTop = '15px';
    controlsDiv.appendChild(viewLabel);

    const viewButtons = document.createElement('div');
    viewButtons.style.cssText = 'display: flex; gap: 5px; margin-top: 5px;';

    const resetBtn = document.createElement('button');
    resetBtn.textContent = 'Reset View';
    resetBtn.style.cssText = 'flex: 1; padding: 5px;';
    resetBtn.addEventListener('click', () => this.resetView());
    viewButtons.appendChild(resetBtn);

    const topBtn = document.createElement('button');
    topBtn.textContent = 'Top View';
    topBtn.style.cssText = 'flex: 1; padding: 5px;';
    topBtn.addEventListener('click', () => this.topView());
    viewButtons.appendChild(topBtn);

    controlsDiv.appendChild(viewButtons);

    // Export button
    const exportBtn = document.createElement('button');
    exportBtn.textContent = 'Export Image';
    exportBtn.style.cssText = 'width: 100%; padding: 10px; margin-top: 15px; background: #0066ff; color: white; border: none; border-radius: 5px; cursor: pointer;';
    exportBtn.addEventListener('click', () => this.exportImage());
    controlsDiv.appendChild(exportBtn);

    // Legend
    const legend = this.createLegend();
    controlsDiv.appendChild(legend);

    this.container.appendChild(controlsDiv);
  }

  /**
   * Create legend.
   * @returns {HTMLElement} Legend element
   */
  createLegend() {
    const legend = document.createElement('div');
    legend.style.cssText = 'margin-top: 15px;';

    const legendTitle = document.createElement('label');
    legendTitle.textContent = 'Severity Legend:';
    legendTitle.style.display = 'block';
    legend.appendChild(legendTitle);

    const colors = [
      { name: 'Critical', color: '#ff0000' },
      { name: 'High', color: '#ff6600' },
      { name: 'Medium', color: '#ffff00' },
      { name: 'Low', color: '#00ff00' },
      { name: 'Info', color: '#0066ff' }
    ];

    colors.forEach(({ name, color }) => {
      const item = document.createElement('div');
      item.style.cssText = 'display: flex; align-items: center; margin-top: 5px;';

      const colorBox = document.createElement('div');
      colorBox.style.cssText = `width: 15px; height: 15px; background: ${color}; margin-right: 10px; border-radius: 3px;`;

      const label = document.createElement('span');
      label.textContent = name;

      item.appendChild(colorBox);
      item.appendChild(label);
      legend.appendChild(item);
    });

    return legend;
  }

  /**
   * Apply filters to graph.
   */
  applyFilters() {
    // Filter nodes based on severity
    this.graph3D.nodes.forEach(node => {
      const severity = node.userData.severity;
      if (this.filters.severity === 'all' || severity === this.filters.severity) {
        node.visible = true;
      } else {
        node.visible = false;
      }
    });
  }

  /**
   * Apply layout to graph.
   * @param {string} layoutType - Layout type
   */
  applyLayout(layoutType) {
    if (layoutType === 'circle') {
      this.graph3D.nodes.forEach((node, index) => {
        const angle = (index / this.graph3D.nodes.length) * Math.PI * 2;
        const radius = 30;
        node.position.x = Math.cos(angle) * radius;
        node.position.z = Math.sin(angle) * radius;
      });
    } else if (layoutType === 'force') {
      const layout = new ForceGraphLayout(this.graph3D.graphData);
      const positions = layout.compute();
      positions.forEach((pos, index) => {
        if (this.graph3D.nodes[index]) {
          this.graph3D.nodes[index].position.x = pos.x;
          this.graph3D.nodes[index].position.z = pos.y;
        }
      });
    }
  }

  /**
   * Reset camera view.
   */
  resetView() {
    this.graph3D.camera.position.set(0, 50, 100);
    this.graph3D.controls.target.set(0, 0, 0);
  }

  /**
   * Set top view.
   */
  topView() {
    this.graph3D.camera.position.set(0, 150, 0);
    this.graph3D.controls.target.set(0, 0, 0);
  }

  /**
   * Export graph as image.
   */
  exportImage() {
    this.graph3D.renderer.render(this.graph3D.scene, this.graph3D.camera);
    const dataURL = this.graph3D.renderer.domElement.toDataURL('image/png');

    const link = document.createElement('a');
    link.download = 'attack-graph.png';
    link.href = dataURL;
    link.click();
  }
}

export default GraphControls;
