import React from 'react';

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends React.Component<{ children: React.ReactNode }, ErrorBoundaryState> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { hasError: true, message: error.message || 'Unexpected rendering error' };
  }

  override render() {
    if (this.state.hasError) {
      return (
        <div className="max-w-2xl mx-auto my-12 bg-white border border-[#E3E0D8] rounded p-6">
          <div className="text-xs font-mono uppercase tracking-wider text-[#B91C1C] mb-1">
            Workspace Recovery Boundary
          </div>
          <h2 className="font-serif text-xl text-[#111110]">A component encountered an unexpected state.</h2>
          <p className="text-xs font-mono text-[#57534E] mt-2 bg-[#F7F6F2] border border-[#E3E0D8] p-3 rounded">
            {this.state.message}
          </p>
          <button
            type="button"
            onClick={() => this.setState({ hasError: false, message: '' })}
            className="mt-4 px-3.5 py-1.5 rounded bg-[#111110] text-[#F7F6F2] text-xs font-medium hover:bg-[#292524] transition"
          >
            Reset Workspace View
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
