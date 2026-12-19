/**
 * 3D Attack Graph Visualization - Three.js based visualization.
 * World-first: 3D attack graph with interactive exploration.
 */

import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';

class AttackGraph3D {
  /**
   * Create 3D attack graph visualization.
   * @param {HTMLElement} container - Container element
   * @param {Object} graphData - Attack graph data
   */
  constructor(container, graphData) {
    this.container = container;
    this.graphData = graphData;
    this.nodes = [];
    this.edges = [];
    this.selectedNode = null;
    this.nodeColors = {
      critical: 0xff0000,
      high: 0xff6600,
      medium: 0xffff00,
      low: 0x00ff00,
      info: 0x0066ff
    };

    this.init();
    this.loadGraph();
    this.animate();
  }

  /**
   * Initialize Three.js scene.
   */
  init() {
    // Scene
    this.scene = new THREE.Scene();
    this.scene.background = new THREE.Color(0x0a0a1a);

    // Camera
    this.camera = new THREE.PerspectiveCamera(
      75,
      this.container.clientWidth / this.container.clientHeight,
      0.1,
      1000
    );
    this.camera.position.set(0, 50, 100);

    // Renderer
    this.renderer = new THREE.WebGLRenderer({ antialias: true });
    this.renderer.setSize(this.container.clientWidth, this.container.clientHeight);
    this.renderer.setPixelRatio(window.devicePixelRatio);
    this.container.appendChild(this.renderer.domElement);

    // Controls
    this.controls = new OrbitControls(this.camera, this.renderer.domElement);
    this.controls.enableDamping = true;
    this.controls.dampingFactor = 0.05;

    // Lights
    const ambientLight = new THREE.AmbientLight(0xffffff, 0.5);
    this.scene.add(ambientLight);

    const pointLight = new THREE.PointLight(0xffffff, 1);
    pointLight.position.set(50, 50, 50);
    this.scene.add(pointLight);

    // Raycaster for interaction
    this.raycaster = new THREE.Raycaster();
    this.mouse = new THREE.Vector2();

    // Event listeners
    window.addEventListener('resize', () => this.onWindowResize());
    this.renderer.domElement.addEventListener('click', (e) => this.onClick(e));
    this.renderer.domElement.addEventListener('mousemove', (e) => this.onMouseMove(e));
  }

  /**
   * Load attack graph data.
   */
  loadGraph() {
    // Create nodes
    this.graphData.nodes.forEach((node, index) => {
      const geometry = new THREE.SphereGeometry(3, 32, 32);
      const material = new THREE.MeshPhongMaterial({
        color: this.nodeColors[node.severity] || this.nodeColors.info,
        shininess: 100
      });
      const sphere = new THREE.Mesh(geometry, material);

      // Position nodes in a circle layout
      const angle = (index / this.graphData.nodes.length) * Math.PI * 2;
      const radius = 30;
      sphere.position.x = Math.cos(angle) * radius;
      sphere.position.z = Math.sin(angle) * radius;
      sphere.position.y = (Math.random() - 0.5) * 20;

      sphere.userData = node;
      this.nodes.push(sphere);
      this.scene.add(sphere);

      // Add label
      this.addLabel(node, sphere.position);
    });

    // Create edges
    this.graphData.edges.forEach((edge) => {
      const fromNode = this.nodes.find(n => n.userData.id === edge.from);
      const toNode = this.nodes.find(n => n.userData.id === edge.to);

      if (fromNode && toNode) {
        const points = [fromNode.position, toNode.position];
        const geometry = new THREE.BufferGeometry().setFromPoints(points);
        const material = new THREE.LineBasicMaterial({
          color: 0x666666,
          linewidth: 2
        });
        const line = new THREE.Line(geometry, material);
        this.edges.push(line);
        this.scene.add(line);
      }
    });

    // Add grid
    const gridHelper = new THREE.GridHelper(100, 20, 0x333333, 0x222222);
    this.scene.add(gridHelper);
  }

  /**
   * Add text label to node.
   * @param {Object} node - Node data
   * @param {THREE.Vector3} position - Node position
   */
  addLabel(node, position) {
    const canvas = document.createElement('canvas');
    const context = canvas.getContext('2d');
    canvas.width = 256;
    canvas.height = 64;

    context.fillStyle = 'rgba(0, 0, 0, 0.8)';
    context.fillRect(0, 0, canvas.width, canvas.height);

    context.fillStyle = 'white';
    context.font = '20px Arial';
    context.fillText(node.title || node.id, 10, 30);

    const texture = new THREE.CanvasTexture(canvas);
    const material = new THREE.SpriteMaterial({ map: texture });
    const sprite = new THREE.Sprite(material);

    sprite.position.copy(position);
    sprite.position.y += 5;
    sprite.scale.set(15, 4, 1);

    this.scene.add(sprite);
  }

  /**
   * Handle window resize.
   */
  onWindowResize() {
    this.camera.aspect = this.container.clientWidth / this.container.clientHeight;
    this.camera.updateProjectionMatrix();
    this.renderer.setSize(this.container.clientWidth, this.container.clientHeight);
  }

  /**
   * Handle mouse click.
   * @param {Event} event - Click event
   */
  onClick(event) {
    const rect = this.renderer.domElement.getBoundingClientRect();
    this.mouse.x = ((event.clientX - rect.left) / rect.width) * 2 - 1;
    this.mouse.y = -((event.clientY - rect.top) / rect.height) * 2 + 1;

    this.raycaster.setFromCamera(this.mouse, this.camera);
    const intersects = this.raycaster.intersectObjects(this.nodes);

    if (intersects.length > 0) {
      this.selectNode(intersects[0].object);
    } else {
      this.deselectNode();
    }
  }

  /**
   * Handle mouse move.
   * @param {Event} event - Mouse move event
   */
  onMouseMove(event) {
    const rect = this.renderer.domElement.getBoundingClientRect();
    this.mouse.x = ((event.clientX - rect.left) / rect.width) * 2 - 1;
    this.mouse.y = -((event.clientY - rect.top) / rect.height) * 2 + 1;

    this.raycaster.setFromCamera(this.mouse, this.camera);
    const intersects = this.raycaster.intersectObjects(this.nodes);

    this.nodes.forEach(node => {
      node.material.emissive.setHex(0x000000);
    });

    if (intersects.length > 0) {
      intersects[0].object.material.emissive.setHex(0x333333);
      this.renderer.domElement.style.cursor = 'pointer';
    } else {
      this.renderer.domElement.style.cursor = 'default';
    }
  }

  /**
   * Select a node.
   * @param {THREE.Mesh} node - Node mesh
   */
  selectNode(node) {
    if (this.selectedNode) {
      this.selectedNode.material.emissive.setHex(0x000000);
    }

    this.selectedNode = node;
    node.material.emissive.setHex(0x666666);

    // Highlight connected nodes
    this.highlightConnectedNodes(node);

    // Emit selection event
    this.container.dispatchEvent(new CustomEvent('nodeSelected', {
      detail: node.userData
    }));
  }

  /**
   * Deselect current node.
   */
  deselectNode() {
    if (this.selectedNode) {
      this.selectedNode.material.emissive.setHex(0x000000);
      this.selectedNode = null;
    }

    this.edges.forEach(edge => {
      edge.material.color.setHex(0x666666);
    });
  }

  /**
   * Highlight nodes connected to selected node.
   * @param {THREE.Mesh} node - Selected node
   */
  highlightConnectedNodes(node) {
    const nodeId = node.userData.id;

    this.edges.forEach(edge => {
      const fromNode = this.nodes.find(n => n.userData.id === this.graphData.edges[this.edges.indexOf(edge)].from);
      const toNode = this.nodes.find(n => n.userData.id === this.graphData.edges[this.edges.indexOf(edge)].to);

      if (fromNode.userData.id === nodeId || toNode.userData.id === nodeId) {
        edge.material.color.setHex(0xffff00);
      } else {
        edge.material.color.setHex(0x666666);
      }
    });
  }

  /**
   * Animation loop.
   */
  animate() {
    requestAnimationFrame(() => this.animate());
    this.controls.update();
    this.renderer.render(this.scene, this.camera);
  }

  /**
   * Focus camera on a node.
   * @param {string} nodeId - Node ID
   */
  focusNode(nodeId) {
    const node = this.nodes.find(n => n.userData.id === nodeId);
    if (node) {
      const targetPosition = node.position.clone();
      targetPosition.y += 20;
      targetPosition.z += 50;

      // Animate camera to position
      const startPosition = this.camera.position.clone();
      const duration = 1000;
      const startTime = Date.now();

      const animateCamera = () => {
        const elapsed = Date.now() - startTime;
        const progress = Math.min(elapsed / duration, 1);
        const eased = 1 - Math.pow(1 - progress, 3);

        this.camera.position.lerpVectors(startPosition, targetPosition, eased);
        this.controls.target.copy(node.position);

        if (progress < 1) {
          requestAnimationFrame(animateCamera);
        }
      };

      animateCamera();
      this.selectNode(node);
    }
  }

  /**
   * Update graph data.
   * @param {Object} newGraphData - New graph data
   */
  updateGraph(newGraphData) {
    // Clear existing
    this.nodes.forEach(node => this.scene.remove(node));
    this.edges.forEach(edge => this.scene.remove(edge));
    this.nodes = [];
    this.edges = [];

    this.graphData = newGraphData;
    this.loadGraph();
  }

  /**
   * Destroy visualization.
   */
  destroy() {
    window.removeEventListener('resize', this.onWindowResize);
    this.renderer.dispose();
    this.container.removeChild(this.renderer.domElement);
  }
}

export default AttackGraph3D;
