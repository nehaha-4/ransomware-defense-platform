import React from 'react'

type State = { error: Error | null }

/** Keeps one broken page from blanking the whole console. */
export default class ErrorBoundary extends React.Component<{ children: React.ReactNode }, State> {
  state: State = { error: null }

  static getDerivedStateFromError(error: Error): State {
    return { error }
  }

  componentDidCatch(error: Error, info: React.ErrorInfo) {
    console.error('Page failed to render', error, info.componentStack)
  }

  render() {
    if (!this.state.error) return this.props.children
    return (
      <div role="alert" className="card p-6 max-w-xl">
        <div className="text-lg font-semibold text-red-300">This page failed to load</div>
        <p className="text-sm text-gray-300 mt-2">{this.state.error.message}</p>
        <button className="btn mt-4" onClick={() => this.setState({ error: null })}>Try again</button>
      </div>
    )
  }
}
