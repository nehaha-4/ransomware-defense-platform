import React from 'react'

export default function Badge({children, severity}:{children:React.ReactNode, severity?:string}){
  const cls = {
    critical: 'bg-red-600 text-white',
    high: 'bg-amber-600 text-white',
    medium: 'bg-yellow-600 text-black',
    low: 'bg-green-600 text-black',
    info: 'bg-gray-600 text-white'
  } as Record<string,string>
  const s = (severity && cls[severity]) || 'bg-gray-600 text-white'
  return <span className={`px-2 py-0.5 rounded text-xs font-semibold ${s}`}>{children}</span>
}
